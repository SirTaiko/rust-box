"""Read only the recorded pool from a stopped, little-endian bbolt v2 cache.

The two B+tree lookups deliberately never export the IP/domain mapping: the
latest owner of an address is not proof of its historical owner.
"""
import ipaddress
import os
import struct


class Unsupported(ValueError):
    pass


def require(ok):
    if not ok:
        raise Unsupported("cannot verify legacy bbolt metadata")


def recorded_prefixes(path):
    if not path.exists():
        return None
    require(path.is_file() and not path.is_symlink())
    with path.open("rb") as file:
        if os.name == "posix":
            import fcntl
            fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
        elif os.name == "nt":
            from fakeip_windows import lock_legacy
            lock_legacy(file)
        size = os.fstat(file.fileno()).st_size

        def read(at, count):
            require(0 <= at and 0 <= count <= 8 * 1024 * 1024 and at + count <= size)
            file.seek(at)
            data = file.read(count)
            require(len(data) == count)
            return data

        def meta(page_number, page_size):
            at = page_number * page_size
            if at + 80 > size:
                return None
            data = read(at, 80)
            page, flags, _, _ = struct.unpack_from("<QHHI", data)
            magic, version, ps, _, root, _, _, high, txid, checksum = struct.unpack_from("<4I6Q", data, 16)
            if (page, flags, magic, version, ps) != (page_number, 4, 0xED0CDAED, 2, page_size):
                return None
            # bbolt's metadata FNV-1a checksum covers the fields preceding checksum.
            calculated = 0xCBF29CE484222325
            for byte in data[16:72]:
                calculated = ((calculated ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
            if checksum != calculated or not 1 < root < high <= size // ps:
                return None
            return txid, ps, root, high

        # When a meta page is damaged the prior transaction may have a different
        # pool. Require both pages to be valid and examine both committed roots.
        candidates = []
        for shift in range(10, 17):
            ps = 1 << shift
            pair = [meta(i, ps) for i in range(2)]
            if all(pair):
                candidates = pair
                break
        require(len(candidates) == 2)

        def lookup(root, ps, high, name, inline=None):
            seen = set()
            for _ in range(64):
                if inline is None:
                    require(root not in seen and 1 < root < high)
                    seen.add(root)
                    ident, flags, count, overflow = struct.unpack("<QHHI", read(root * ps, 16))
                    require(ident == root and root + overflow < high)
                    data = read(root * ps, (1 + overflow) * ps)
                else:
                    data = inline
                    require(len(data) >= 16)
                    _, flags, count, overflow = struct.unpack_from("<QHHI", data)
                    require(flags == 2 and overflow == 0)
                    inline = None
                require(flags in (1, 2) and len(data) >= 16 + 16 * count)
                branch = None
                previous = None
                for i in range(count):
                    element = 16 + 16 * i
                    if flags == 1:
                        pos, klen, child = struct.unpack_from("<IIQ", data, element)
                        vlen = 0
                    else:
                        kinds, pos, klen, vlen = struct.unpack_from("<4I", data, element)
                    start = element + pos
                    require(16 + count * 16 <= start <= start + klen + vlen <= len(data))
                    key = data[start:start + klen]
                    require(previous is None or previous < key)
                    previous = key
                    if flags == 1:
                        if branch is None or key <= name:
                            branch = child
                    elif key == name:
                        return kinds, data[start + klen:start + klen + vlen]
                if flags == 2:
                    return None
                require(branch is not None)
                root = branch
            raise Unsupported("legacy bbolt tree exceeds depth limit")

        ranges = set()
        for _, ps, root, high in candidates:
            bucket = lookup(root, ps, high, b"fakeip_address")
            if bucket is None:
                continue
            flags, value = bucket
            require(flags == 1 and len(value) >= 16)
            child, _ = struct.unpack_from("<QQ", value)
            record = lookup(child, ps, high, b"fakeip_metadata", None if child else value[16:])
            require(record is not None and record[0] == 0)
            data = record[1]
            parts = []
            for _ in range(4):
                require(len(data) >= 2)
                length = struct.unpack_from("!H", data)[0]
                require(length <= len(data) - 2)
                parts.append(data[2:2 + length])
                data = data[2 + length:]
            require(not data and len(parts[0]) == 5 and len(parts[1]) <= 1)
            ranges.add(ipaddress.IPv4Network((int.from_bytes(parts[0][:4], 'big'), parts[0][4]), strict=True))
        return ranges
