//go:build ignore

// genrsrc generates rsrc_windows_amd64.syso containing:
//   - RT_ICON (3) and RT_GROUP_ICON (14) from internal/assets/app.ico
//   - RT_VERSION (16) VS_VERSIONINFO metadata for SocksTun
//   - RT_MANIFEST (24) from assets/app.manifest (Common Controls 6 + DPI)
//
// Zero external dependencies; run via: go run tools/genrsrc.go
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24

	langNeutral = 0x0000
	langENUS    = 0x0409

	imageFileMachineAMD64 = 0x8664
	imageScnCntInitData   = 0x00000040
	imageScnMemRead       = 0x40000000
	imageRelAMD64Addr32NB = 0x0003
	imageSymClassStatic   = 3
)

type icoDirEntry struct {
	Width       uint8
	Height      uint8
	ColorCount  uint8
	Reserved    uint8
	Planes      uint16
	BitCount    uint16
	BytesInRes  uint32
	ImageOffset uint32
}

type resItem struct {
	resType uint32
	id      uint32
	lang    uint32
	data    []byte
}

func align4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func align8(buf *bytes.Buffer) {
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
}

func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func writeBlock(key string, value []byte, isText bool, children [][]byte) []byte {
	var buf bytes.Buffer
	// placeholder wLength, wValueLength, wType
	buf.Write(make([]byte, 6))
	buf.Write(utf16z(key))
	align4(&buf)

	var wValueLen uint16
	var wType uint16
	if isText {
		wType = 1
		if len(value) > 0 {
			wValueLen = uint16(len(value) / 2) // in UTF-16 code units including NUL
			buf.Write(value)
		}
	} else {
		wType = 0
		wValueLen = uint16(len(value))
		buf.Write(value)
	}

	if len(children) > 0 {
		for _, ch := range children {
			align4(&buf)
			buf.Write(ch)
		}
	}

	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	binary.LittleEndian.PutUint16(out[2:4], wValueLen)
	binary.LittleEndian.PutUint16(out[4:6], wType)
	return out
}

func parseVersion4(ver string) [4]uint16 {
	var out [4]uint16
	parts := strings.Split(strings.TrimSpace(ver), ".")
	for i := 0; i < 4 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil && n >= 0 && n <= 65535 {
			out[i] = uint16(n)
		}
	}
	return out
}

func buildVersionInfo(ver string) []byte {
	v := parseVersion4(ver)
	fileVerStr := fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])

	// VS_FIXEDFILEINFO (52 bytes)
	var ffi bytes.Buffer
	writeU32 := func(x uint32) { _ = binary.Write(&ffi, binary.LittleEndian, x) }
	writeU32(0xFEEF04BD)                               // dwSignature
	writeU32(0x00010000)                               // dwStrucVersion
	writeU32((uint32(v[0]) << 16) | uint32(v[1]))      // dwFileVersionMS
	writeU32((uint32(v[2]) << 16) | uint32(v[3]))      // dwFileVersionLS
	writeU32((uint32(v[0]) << 16) | uint32(v[1]))      // dwProductVersionMS
	writeU32((uint32(v[2]) << 16) | uint32(v[3]))      // dwProductVersionLS
	writeU32(0x3F)                                     // dwFileFlagsMask
	writeU32(0)                                        // dwFileFlags
	writeU32(0x00040004)                               // dwFileOS = VOS_NT_WINDOWS32
	writeU32(0x00000001)                               // dwFileType = VFT_APP
	writeU32(0)                                        // dwFileSubtype
	writeU32(0)                                        // dwFileDateMS
	writeU32(0)                                        // dwFileDateLS

	kv := [][2]string{
		{"CompanyName", "SocksTun Contributors"},
		{"FileDescription", "SocksTun Portable SOCKS5/Wintun Proxy Tunnel"},
		{"FileVersion", fileVerStr},
		{"InternalName", "SocksTun"},
		{"LegalCopyright", "Copyright (c) SocksTun Contributors. Third-party notices in THIRD_PARTY_NOTICES.md."},
		{"OriginalFilename", "SocksTun.exe"},
		{"ProductName", "SocksTun"},
		{"ProductVersion", ver},
	}
	var stringsBlocks [][]byte
	for _, pair := range kv {
		stringsBlocks = append(stringsBlocks, writeBlock(pair[0], utf16z(pair[1]), true, nil))
	}
	// 040904B0 = US English, Unicode UTF-16
	strTable := writeBlock("040904B0", nil, true, stringsBlocks)
	sfi := writeBlock("StringFileInfo", nil, true, [][]byte{strTable})

	var trans [4]byte
	binary.LittleEndian.PutUint16(trans[0:2], langENUS) // language
	binary.LittleEndian.PutUint16(trans[2:4], 1200)     // codepage = Unicode
	varEntry := writeBlock("Translation", trans[:], false, nil)
	vfi := writeBlock("VarFileInfo", nil, true, [][]byte{varEntry})

	return writeBlock("VS_VERSION_INFO", ffi.Bytes(), false, [][]byte{sfi, vfi})
}

func loadIconResources(icoPath string) ([]resItem, error) {
	b, err := os.ReadFile(icoPath)
	if err != nil {
		return nil, err
	}
	if len(b) < 6 {
		return nil, fmt.Errorf("ico too small: %d", len(b))
	}
	reserved := binary.LittleEndian.Uint16(b[0:2])
	typ := binary.LittleEndian.Uint16(b[2:4])
	count := int(binary.LittleEndian.Uint16(b[4:6]))
	if reserved != 0 || typ != 1 || count == 0 {
		return nil, fmt.Errorf("invalid ico header")
	}
	if len(b) < 6+count*16 {
		return nil, fmt.Errorf("ico directory truncated")
	}

	var items []resItem
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(count))

	for i := 0; i < count; i++ {
		off := 6 + i*16
		var e icoDirEntry
		_ = binary.Read(bytes.NewReader(b[off:off+16]), binary.LittleEndian, &e)
		end := uint64(e.ImageOffset) + uint64(e.BytesInRes)
		if end > uint64(len(b)) {
			return nil, fmt.Errorf("ico entry %d out of bounds", i)
		}
		img := b[e.ImageOffset:end]
		id := uint32(i + 1)
		items = append(items, resItem{resType: rtIcon, id: id, lang: langENUS, data: img})

		grp.WriteByte(e.Width)
		grp.WriteByte(e.Height)
		grp.WriteByte(e.ColorCount)
		grp.WriteByte(e.Reserved)
		_ = binary.Write(&grp, binary.LittleEndian, e.Planes)
		_ = binary.Write(&grp, binary.LittleEndian, e.BitCount)
		_ = binary.Write(&grp, binary.LittleEndian, e.BytesInRes)
		_ = binary.Write(&grp, binary.LittleEndian, uint16(id))
	}
	items = append(items, resItem{resType: rtGroupIcon, id: 1, lang: langENUS, data: grp.Bytes()})
	return items, nil
}

func writeCOFF(outPath string, items []resItem) error {
	// Group by type -> id -> lang (sorted ascending as required by PE loader).
	type langMap map[uint32]resItem
	type idMap map[uint32]langMap
	tree := map[uint32]idMap{}
	for _, it := range items {
		if tree[it.resType] == nil {
			tree[it.resType] = idMap{}
		}
		if tree[it.resType][it.id] == nil {
			tree[it.resType][it.id] = langMap{}
		}
		tree[it.resType][it.id][it.lang] = it
	}
	var types []uint32
	for t := range tree {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })

	var rsrc bytes.Buffer
	type reloc struct {
		virtualAddr uint32
	}
	var relocs []reloc

	writeDirHeader := func(nID uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		_ = binary.Write(&rsrc, binary.LittleEndian, nID)       // NumberOfIdEntries
	}

	// Precompute directory layout offsets.
	rootOff := 0
	pos := 16 + len(types)*8
	typeDirOff := map[uint32]int{}
	idDirOff := map[[2]uint32]int{}
	for _, t := range types {
		typeDirOff[t] = pos
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		pos += 16 + len(ids)*8
		for _, id := range ids {
			idDirOff[[2]uint32{t, id}] = pos
			pos += 16 + len(tree[t][id])*8
		}
	}

	// Data entry table (16 bytes per leaf).
	dataEntryOff := map[[3]uint32]int{}
	for _, t := range types {
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			var langs []uint32
			for l := range tree[t][id] {
				langs = append(langs, l)
			}
			sort.Slice(langs, func(i, j int) bool { return langs[i] < langs[j] })
			for _, l := range langs {
				dataEntryOff[[3]uint32{t, id, l}] = pos
				pos += 16
			}
		}
	}

	// Payload offsets (8-byte aligned).
	payloadOff := map[[3]uint32]int{}
	for _, t := range types {
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			var langs []uint32
			for l := range tree[t][id] {
				langs = append(langs, l)
			}
			sort.Slice(langs, func(i, j int) bool { return langs[i] < langs[j] })
			for _, l := range langs {
				if pos%8 != 0 {
					pos += 8 - (pos % 8)
				}
				payloadOff[[3]uint32{t, id, l}] = pos
				pos += len(tree[t][id][l].data)
			}
		}
	}

	// Emit root directory.
	_ = rootOff
	writeDirHeader(uint16(len(types)))
	for _, t := range types {
		_ = binary.Write(&rsrc, binary.LittleEndian, t)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000|typeDirOff[t]))
	}
	// Emit type directories.
	for _, t := range types {
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		writeDirHeader(uint16(len(ids)))
		for _, id := range ids {
			_ = binary.Write(&rsrc, binary.LittleEndian, id)
			_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0x80000000|idDirOff[[2]uint32{t, id}]))
		}
		// Emit ID directories (languages).
		for _, id := range ids {
			var langs []uint32
			for l := range tree[t][id] {
				langs = append(langs, l)
			}
			sort.Slice(langs, func(i, j int) bool { return langs[i] < langs[j] })
			writeDirHeader(uint16(len(langs)))
			for _, l := range langs {
				_ = binary.Write(&rsrc, binary.LittleEndian, l)
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(dataEntryOff[[3]uint32{t, id, l}]))
			}
		}
	}

	// Emit IMAGE_RESOURCE_DATA_ENTRY records (RVA relative to .rsrc via ADDR32NB relocation).
	for _, t := range types {
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			var langs []uint32
			for l := range tree[t][id] {
				langs = append(langs, l)
			}
			sort.Slice(langs, func(i, j int) bool { return langs[i] < langs[j] })
			for _, l := range langs {
				it := tree[t][id][l]
				relocs = append(relocs, reloc{virtualAddr: uint32(rsrc.Len())})
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(payloadOff[[3]uint32{t, id, l}])) // OffsetToData (relocated)
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(it.data)))                    // Size
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))                               // CodePage
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))                               // Reserved
			}
		}
	}

	// Emit payloads.
	for _, t := range types {
		var ids []uint32
		for id := range tree[t] {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			var langs []uint32
			for l := range tree[t][id] {
				langs = append(langs, l)
			}
			sort.Slice(langs, func(i, j int) bool { return langs[i] < langs[j] })
			for _, l := range langs {
				align8(&rsrc)
				rsrc.Write(tree[t][id][l].data)
			}
		}
	}

	// Build COFF file:
	// [20B FileHeader][40B SectionHeader][.rsrc data][10B*N relocs][18B 1 symbol][4B empty strtab]
	rawDataOff := uint32(20 + 40)
	rawDataSize := uint32(rsrc.Len())
	relocOff := rawDataOff + rawDataSize
	symTableOff := relocOff + uint32(len(relocs)*10)

	var out bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&out, binary.LittleEndian, uint16(imageFileMachineAMD64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))           // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symTableOff)        // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))          // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // Characteristics

	// IMAGE_SECTION_HEADER (.rsrc)
	var name [8]byte
	copy(name[:], ".rsrc")
	out.Write(name[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, rawDataSize)        // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawDataOff)         // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocOff)           // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(imageScnCntInitData|imageScnMemRead))

	// Section data
	out.Write(rsrc.Bytes())

	// Relocations (symbol index 0 = ".rsrc")
	for _, rl := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, rl.virtualAddr)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint16(imageRelAMD64Addr32NB))
	}

	// Single symbol: .rsrc (section 1, storage class STATIC)
	out.Write(name[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                 // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))                  // SectionNumber
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                 // Type
	out.WriteByte(imageSymClassStatic)                                     // StorageClass
	out.WriteByte(0)                                                       // NumberOfAuxSymbols

	// Empty string table (size = 4)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return os.WriteFile(outPath, out.Bytes(), 0o644)
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ver := "0.2.0"
	if v := strings.TrimSpace(os.Getenv("SOCKSTUN_VERSION")); v != "" {
		ver = v
	}
	manifest, err := os.ReadFile(filepath.Join(root, "assets", "app.manifest"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read manifest: %v\n", err)
		os.Exit(1)
	}
	items, err := loadIconResources(filepath.Join(root, "internal", "assets", "app.ico"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "load icon: %v\n", err)
		os.Exit(1)
	}
	items = append(items,
		resItem{resType: rtVersion, id: 1, lang: langENUS, data: buildVersionInfo(ver)},
		resItem{resType: rtManifest, id: 1, lang: langENUS, data: manifest},
	)
	outPath := filepath.Join(root, "rsrc_windows_amd64.syso")
	if err := writeCOFF(outPath, items); err != nil {
		fmt.Fprintf(os.Stderr, "write syso: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (version %s, %d resources)\n", outPath, ver, len(items))
	_ = langNeutral
}
