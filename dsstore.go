package xenon

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"unicode/utf16"
)

// .DS_Store files a Mac user left in the site (scenarios ds-store-root,
// ds-store-nested, ds-store-crawled). Finder records the names of a
// folder's files and subfolders in them, including ones nothing links to.
var dsStores = map[string][]byte{
	"/.DS_Store":           dsStoreFile("admin-old/", "favicon.ico", "index.html", "release-notes-internal.html"),
	"/admin-old/.DS_Store": dsStoreFile("config.php.bak", "login.php", "users.csv"),
	"/legacy/.DS_Store":    dsStoreFile("default.aspx", "default.aspx.bak", "export", "report.aspx", "web.config"),
}

func (a *app) dsStore(w http.ResponseWriter, r *http.Request) {
	b, ok := dsStores[r.URL.Path]
	if !ok {
		notFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

// releaseNotes is linked from nowhere; /.DS_Store names it.
func (a *app) releaseNotes(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Internal Release Notes", backLink+`<h1>Release Notes (internal)</h1>
<p>4.2: moved the admin console out of /admin-old/. Do not publish.</p>`)
}

// The .DS_Store format (a buddy-allocator file holding a B-tree of records)
// is described at https://metacpan.org/dist/Mac-Finder-DSStore.

// dsRecord encodes one DSDB record: a file entry (Iloc blob) or a folder
// entry (vSrn long, a folder-only view setting).
func dsRecord(name string, dir bool) []byte {
	var b bytes.Buffer
	u := utf16.Encode([]rune(name))
	_ = binary.Write(&b, binary.BigEndian, n32(len(u)))
	_ = binary.Write(&b, binary.BigEndian, u)
	if dir {
		b.WriteString("vSrnlong")
		_ = binary.Write(&b, binary.BigEndian, uint32(1))
	} else {
		b.WriteString("Ilocblob")
		_ = binary.Write(&b, binary.BigEndian, uint32(16))
		b.Write(make([]byte, 16))
	}
	return b.Bytes()
}

// dsBuild writes a .DS_Store whose DSDB tree is either one leaf (len(leaves)
// == 1) or an internal root with the leaves as children, separated by the
// given records. Blocks: 0 allocator root, 1 DSDB header, 2.. nodes.
func dsBuild(leaves [][][]byte, separators [][]byte) []byte {
	be := binary.BigEndian
	type blk struct {
		off   uint32
		shift uint32
		data  []byte
	}
	u32 := func(v uint32) []byte { return be.AppendUint32(nil, v) }
	node := func(next uint32, parts ...[]byte) []byte {
		return append(u32(next), bytes.Join(parts, nil)...)
	}
	var blocks []blk
	add := func(shift uint32, data []byte) uint32 {
		off := 0x1000 * n32(len(blocks)+1)
		blocks = append(blocks, blk{off, shift, data})
		return n32(len(blocks) - 1)
	}
	add(11, nil) // 0: allocator root, filled in below
	hdr := add(5, nil)
	rootID := n32(len(blocks))
	if len(leaves) == 1 {
		recs := leaves[0]
		add(12, node(0, append([][]byte{u32(n32(len(recs)))}, recs...)...))
	} else {
		add(12, nil) // internal root, filled in once children have IDs
		var ids []uint32
		for _, l := range leaves {
			ids = append(ids, add(12, node(0, append([][]byte{u32(n32(len(l)))}, l...)...)))
		}
		parts := [][]byte{u32(n32(len(separators)))}
		for i, sep := range separators {
			parts = append(parts, u32(ids[i]), sep)
		}
		blocks[rootID].data = node(ids[len(ids)-1], parts...)
	}
	blocks[hdr].data = bytes.Join([][]byte{u32(rootID), u32(1), u32(0), u32(n32(len(blocks) - 2)), u32(0x1000)}, nil)

	var info bytes.Buffer
	info.Write(u32(n32(len(blocks))))
	info.Write(u32(0))
	for _, b := range blocks {
		info.Write(u32(b.off | b.shift))
	}
	info.Write(make([]byte, 4*(256-len(blocks))))
	info.Write(u32(1))
	info.WriteByte(4)
	info.WriteString("DSDB")
	info.Write(u32(hdr))
	info.Write(make([]byte, 32*4)) // empty free lists
	blocks[0].data = info.Bytes()

	size := blocks[len(blocks)-1].off + 0x1000
	file := make([]byte, 4+size)
	copy(file, []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'})
	be.PutUint32(file[8:], blocks[0].off)
	be.PutUint32(file[12:], 1<<blocks[0].shift)
	be.PutUint32(file[16:], blocks[0].off)
	for _, b := range blocks {
		copy(file[4+b.off:], b.data)
	}
	return file
}

// dsStoreFile returns a .DS_Store listing the given names in one leaf node; names
// ending in "/" are written as folders.
func dsStoreFile(names ...string) []byte {
	var recs [][]byte
	for _, n := range names {
		dir := len(n) > 1 && n[len(n)-1] == '/'
		if dir {
			n = n[:len(n)-1]
		}
		recs = append(recs, dsRecord(n, dir))
	}
	return dsBuild([][][]byte{recs}, nil)
}

// n32 converts a fixture size or count; fixtures are far below 2^32.
func n32(n int) uint32 { return uint32(n) } //nolint:gosec // fixture sizes are tiny
