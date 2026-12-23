package provider

import "strings"

const blockScanLimit = 1024

type blockDisk struct {
	probe      *activity
	name       string
	controller string
	wwid       string
	deviceWWID bool
	stat       attributeID
}

type blockTopology struct {
	disks      []blockDisk
	parents    map[string]string
	partitions []string
	stacks     []string
	mirrors    []string
	scanned    int
}

func (graph *blockTopology) add(probe *activity, path, name, controller string) bool {
	if graph.parents == nil {
		graph.parents = make(map[string]string, maxActivityDevices)
	}

	wwid := attribute(path + "/wwid")

	deviceWWID := wwid == "" && attribute(path+"/nsid") == ""
	if deviceWWID {
		wwid = attribute(path + "/device/wwid")
	}

	switch strings.ToLower(wwid) {
	case "unknown", "none", "n/a", "(null)":
		wwid = ""
	}

	_, identifier, found := strings.Cut(wwid, ".")
	if !found {
		identifier = wwid
	}

	if strings.Trim(identifier, "0.-:") == "" {
		wwid = ""
	}

	stat := attributeIdentity(path + "/stat")

	for index := range graph.disks {
		other := &graph.disks[index]
		sameStat := stat.inode != 0 && stat == other.stat

		// A shared parent attribute can identify a controller, not a disk.
		sharedParent := controller == other.controller && (deviceWWID || other.deviceWWID)
		sameWWID := !sharedParent && wwid != "" && wwid == other.wwid

		if probe.device == other.probe.device || sameStat || sameWWID {
			other.probe.storage.Aliases++
			graph.join(name, other.name)

			return false
		}
	}

	probe.storage = new(storageInfo)

	graph.disks = append(graph.disks, blockDisk{
		probe:      probe,
		name:       name,
		controller: controller,
		wwid:       wwid,
		deviceWWID: deviceWWID,
		stat:       stat,
	})

	return true
}

// Sysfs uses block names in both directions. Union the edges so that a
// partition, a missing reverse link or a cycle needs no recursive traversal.
func (graph *blockTopology) root(name string) string {
	for graph.parents[name] != "" {
		parent := graph.parents[name]

		ancestor := graph.parents[parent]
		if ancestor != "" {
			graph.parents[name] = ancestor
		}

		name = parent
	}

	return name
}

func (graph *blockTopology) join(left, right string) {
	first := graph.root(left)
	second := graph.root(right)

	if first != second {
		graph.parents[first] = second
	}
}

func (graph *blockTopology) links(path, name string) {
	for _, holder := range directory(path + "/holders") {
		if graph.scanned >= blockScanLimit {
			return
		}

		graph.scanned++
		graph.join(name, holder)
		graph.stacks = append(graph.stacks, holder)
	}

	for _, slave := range directory(path + "/slaves") {
		if graph.scanned >= blockScanLimit {
			return
		}

		graph.scanned++
		graph.join(slave, name)
		graph.stacks = append(graph.stacks, name)
	}
}

func (graph *blockTopology) contains(root string, names []string) bool {
	for _, name := range names {
		if graph.root(name) == root {
			return true
		}
	}

	return false
}

func (graph *blockTopology) resolve(root string, names []string) {
	if len(graph.disks) == 0 {
		return
	}

	for _, name := range names {
		if graph.scanned >= blockScanLimit {
			break
		}

		path := root + "/" + name

		graph.scanned++
		graph.links(path, name)

		level := attribute(path + "/md/level")
		if level == "raid1" || level == "raid10" {
			graph.mirrors = append(graph.mirrors, name)
		}

		for _, child := range directory(path) {
			if !strings.HasPrefix(child, name) || graph.scanned >= blockScanLimit {
				continue
			}

			graph.scanned++

			partition := path + "/" + child
			if attribute(partition+"/partition") == "" {
				continue
			}

			graph.join(child, name)
			graph.partitions = append(graph.partitions, child)
			graph.links(partition, child)
		}
	}

	// Record stack evidence before joining controllers: a sibling namespace
	// on the same controller need not be a member of the same array.
	for index := range graph.disks {
		disk := &graph.disks[index]
		info := disk.probe.storage
		component := graph.root(disk.name)

		disk.probe.backing = component

		info.Stack = graph.contains(component, graph.stacks)
		info.Mirror = graph.contains(component, graph.mirrors)
		info.Partition = info.Stack && graph.contains(component, graph.partitions)
		info.Incomplete = graph.scanned >= blockScanLimit || len(names) == 256
	}

	for index := range graph.disks {
		disk := &graph.disks[index]

		for prior := range index {
			other := &graph.disks[prior]
			if disk.controller == other.controller {
				disk.probe.storage.Controller = true
				other.probe.storage.Controller = true

				graph.join(disk.name, other.name)
			}
		}
	}

	for index := range graph.disks {
		disk := &graph.disks[index]
		disk.probe.device = "storage:" + graph.root(disk.name)
	}
}
