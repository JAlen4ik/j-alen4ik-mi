"""Bounded reader of source modules in an OOXML VBA project (MS-CFB and MS-OVBA)."""
import codecs
import struct

OLE = bytes.fromhex("d0cf11e0a1b11ae1")
END, FREE, FAT = 0xfffffffe, 0xffffffff, 0xfffffffd
PROJECT_LIMIT = 2 << 20
SOURCE_LIMIT = 256 << 10


class Unsupported(ValueError):
    """The project cannot be interpreted within the static profile."""


def require(valid, reason):
    if not valid:
        raise Unsupported(reason)


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


class Compound:
    """Read named child streams only. No archive path is exported to disk."""
    def __init__(self, data):
        require(512 <= len(data) <= PROJECT_LIMIT and data.startswith(OLE), "Invalid OLE header.")
        version, order, shift, mini_shift = struct.unpack_from("<4H", data, 26)
        require((version, shift) in ((3, 9), (4, 12)) and order == 0xfffe and mini_shift == 6
                and u32(data, 56) == 4096, "Unsupported OLE layout.")
        self.data = data
        self.sector_size = 1 << shift
        self.count = len(data) // self.sector_size - 1
        require(self.count > 0 and len(data) % self.sector_size == 0, "Invalid OLE sector boundaries.")
        nfat = u32(data, 44)
        require(0 < nfat <= 109 and u32(data, 72) == 0, "DIFAT table outside the supported OLE profile.")
        sectors = struct.unpack_from(f"<{nfat}I", data, 76)
        require(len(set(sectors)) == nfat, "Repeated FAT sector.")
        self.fat = tuple(v[0] for sid in sectors for v in struct.iter_unpack("<I", self.sector(sid)))
        require(len(self.fat) >= self.count and all(self.fat[i] == FAT for i in sectors), "Invalid FAT.")
        directory = self.chain(u32(data, 48), self.fat, self.sector, self.sector_size, None, 1 << 20)
        self.entries = {}
        for pos in range(0, len(directory), 128):
            d = directory[pos:pos+128]
            kind = d[66]
            if not kind:
                continue
            length = struct.unpack_from("<H", d, 64)[0]
            require(kind in (1, 2, 5) and 2 <= length <= 64 and length % 2 == 0
                    and d[length-2:length] == b"\0\0", "Damaged OLE directory entry.")
            name = d[:length-2].decode("utf-16le")
            left, right, child = struct.unpack_from("<3I", d, 68)
            size = struct.unpack_from("<Q", d, 120)[0] if version == 4 else u32(d, 120)
            self.entries[pos // 128] = (name, kind, left, right, child, u32(d, 116), size)
        root = self.entries.get(0)
        require(root and root[1] == 5, "OLE root directory missing.")
        self.mini = self.chain(root[5], self.fat, self.sector, self.sector_size, root[6], PROJECT_LIMIT)
        raw = self.chain(u32(data, 60), self.fat, self.sector, self.sector_size,
                         u32(data, 64) * self.sector_size, PROJECT_LIMIT)
        self.mfat = tuple(x[0] for x in struct.iter_unpack("<I", raw))

    def sector(self, sid):
        require(sid < self.count, "OLE sector number out of bounds.")
        start = (sid + 1) * self.sector_size
        return self.data[start:start + self.sector_size]

    @staticmethod
    def chain(start, table, read, unit, size, limit):
        require(size is None or size <= limit, "OLE stream limit exceeded.")
        pieces, seen = [], set()
        sid = start
        if size == 0 and sid in (FREE, END):
            return b""
        while sid != END:
            require(sid < len(table) and sid not in seen and len(pieces) * unit < limit,
                    "Invalid or excessive OLE sector chain.")
            require(size is None or len(pieces) * unit < size, "Unexpected extra OLE sector.")
            piece = read(sid)
            require(len(piece) == unit, "Truncated OLE sector.")
            seen.add(sid)
            pieces.append(piece)
            sid = table[sid]
        result = b"".join(pieces)
        require(size is None or len(result) >= size, "Truncated OLE stream.")
        return result[:size]

    def children(self, parent):
        names, seen = {}, set()
        todo = [self.entries[parent][4]]
        while todo:
            sid = todo.pop()
            if sid == FREE:
                continue
            require(sid in self.entries and sid not in seen and sid != parent, "Incomplete OLE directory tree.")
            name, kind, left, right, *_ = self.entries[sid]
            key = name.casefold()
            require(kind in (1, 2) and key not in names, "Ambiguous OLE directory name.")
            names[key] = sid
            seen.add(sid)
            todo.extend((left, right))
        return names

    def stream(self, index):
        _, kind, _, _, _, start, size = self.entries[index]
        require(kind == 2, "An OLE stream was expected.")
        if size < 4096:
            return self.chain(start, self.mfat, lambda n: self.mini[n*64:(n+1)*64], 64, size, 4096)
        return self.chain(start, self.fat, self.sector, self.sector_size, size, PROJECT_LIMIT)


def decompress(data, limit):
    require(data[:1] == b"\x01", "Missing compressed VBA stream header.")
    out = bytearray()
    pos = 1
    while pos < len(data):
        require(pos + 2 <= len(data), "Damaged VBA chunk header.")
        header = struct.unpack_from("<H", data, pos)[0]
        stop = pos + (header & 0xfff) + 3
        pos += 2
        require((header & 0x7000) == 0x3000 and stop <= len(data), "Invalid VBA chunk length.")
        if not header & 0x8000:
            require(stop-pos == 4096, "Invalid uncompressed VBA chunk length.")
            chunk = data[pos:stop]
            pos = stop
        else:
            chunk = bytearray()
            while pos < stop:
                bits = data[pos]
                pos += 1
                for bit in range(8):
                    if pos == stop:
                        break
                    if bits & (1 << bit):
                        require(pos + 2 <= stop and chunk, "Invalid compressed VBA reference.")
                        token = struct.unpack_from("<H", data, pos)[0]
                        pos += 2
                        length_bits = 16 - max(4, (len(chunk)-1).bit_length())
                        distance = (token >> length_bits) + 1
                        count = (token & ((1 << length_bits)-1)) + 3
                        require(distance <= len(chunk) and len(chunk)+count <= 4096, "VBA reference outside the chunk.")
                        for _ in range(count):
                            chunk.append(chunk[-distance])
                    else:
                        require(len(chunk) < 4096, "VBA chunk limit exceeded.")
                        chunk.append(data[pos])
                        pos += 1
        require(len(out)+len(chunk) <= limit, "VBA source limit exceeded.")
        out.extend(chunk)
    return bytes(out)


class Records:
    def __init__(self, data, pos=0):
        self.data = data
        self.pos = pos

    def kind(self):
        return int.from_bytes(self.data[self.pos:self.pos+2], "little")

    def take(self, kind, size=None):
        require(self.pos+6 <= len(self.data) and self.kind() == kind, "Unsupported VBA module table.")
        length = u32(self.data, self.pos+2)
        start = self.pos+6
        require(start+length <= len(self.data) and (size is None or length == size), "Damaged VBA record.")
        self.pos = start+length
        return self.data[start:self.pos]


def module_table(records, codec):
    count = int.from_bytes(records.take(0x0f, 2), "little")
    require(0 < count <= 24, "Module count outside the supported profile.")
    records.take(0x13, 2)
    modules = []
    for _ in range(count):
        name = records.take(0x19).decode(codec)
        if records.kind() == 0x47:
            name = records.take(0x47).decode("utf-16le")
        ansi = records.take(0x1a).decode(codec)
        stream = records.take(0x32).decode("utf-16le") or ansi
        records.take(0x1c)
        records.take(0x48)
        offset = u32(records.take(0x31, 4), 0)
        records.take(0x1e, 4)
        records.take(0x2c, 2)
        kind = records.kind()
        require(kind in (0x21, 0x22), "Unknown VBA module kind.")
        records.take(kind, 0)
        for optional in (0x25, 0x28):
            if records.kind() == optional:
                records.take(optional, 0)
        records.take(0x2b, 0)
        require(name and stream and len(name) <= 128 and len(stream) <= 31, "Invalid VBA module name.")
        modules.append((name, stream, offset))
    records.take(0x10, 0)
    require(records.pos == len(records.data), "Unexpected data in VBA module table.")
    return modules


def read_modules(data):
    ole = Compound(data)
    children = ole.children(0)
    require("vba" in children and ole.entries[children["vba"]][1] == 1, "VBA directory missing.")
    streams = ole.children(children["vba"])
    require("dir" in streams, "Missing VBA/dir table.")
    directory = decompress(ole.stream(streams["dir"]), SOURCE_LIMIT)
    head = Records(directory)
    head.take(1, 4)
    if head.kind() == 0x4a:
        head.take(0x4a, 4)
    head.take(2, 4)
    head.take(0x14, 4)
    codepage = int.from_bytes(head.take(3, 2), "little")
    try:
        codec = codecs.lookup("utf-8" if codepage == 65001 else f"cp{codepage}").name
    except LookupError as exc:
        raise Unsupported("Unsupported VBA project encoding.") from exc
    # References have variable layouts. Accept only a unique, complete module table
    # ending at the project terminator, with stream names resolved in this VBA storage.
    signature = b"\x0f\0\x02\0\0\0"
    require(directory.count(signature) <= 12, "Ambiguous VBA table.")
    tables = []
    start = directory.find(signature, head.pos)
    while start >= 0:
        try:
            table = module_table(Records(directory, start), codec)
        except (ValueError, struct.error):
            pass
        else:
            names = [stream.casefold() for _, stream, _ in table]
            if len(set(names)) == len(names) and all(n in streams for n in names):
                tables.append(table)
        start = directory.find(signature, start+1)
    require(len(tables) == 1, "VBA table cannot be mapped unambiguously to streams.")
    remaining = SOURCE_LIMIT
    for name, stream, offset in tables[0]:
        raw = ole.stream(streams[stream.casefold()])
        require(offset < len(raw), "Module source unavailable.")
        source = decompress(raw[offset:], remaining)
        remaining -= len(source)
        yield name, stream, source.decode(codec)
