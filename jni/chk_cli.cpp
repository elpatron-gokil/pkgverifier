#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <sys/stat.h>
#include <zlib.h>

static const char* BLOCKED_PKGS[] = {
    "com.eltavine.duckdetector",
    "com.reveny.nativecheck",
    nullptr
};

static uint16_t read_le16(const uint8_t* p) { return (uint16_t)(*p) | ((uint16_t)(*(p + 1)) << 8); }
static uint32_t read_le32(const uint8_t* p) {
    return (uint32_t)(*p) | ((uint32_t)(*(p + 1)) << 8) | ((uint32_t)(*(p + 2)) << 16) | ((uint32_t)(*(p + 3)) << 24);
}
static bool matches_pkg(const uint8_t* buf, size_t len) {
    for (int k = 0; *(BLOCKED_PKGS + k) != nullptr; k++) {
        const char* pkg = *(BLOCKED_PKGS + k);
        size_t alen = strlen(pkg);
        if (len >= alen && memmem(buf, len, pkg, alen) != nullptr) return true;
        if (len >= alen * 2) {
            size_t limit = len - alen * 2;
            for (size_t i = 0; i <= limit; i++) {
                if (*(buf + i) == (uint8_t)(*pkg) && *(buf + i + 1) == 0) {
                    bool ok = true;
                    for (size_t j = 1; j < alen; j++) {
                        if (*(buf + i + j * 2) != (uint8_t)(*(pkg + j)) || *(buf + i + j * 2 + 1) != 0) { ok = false; break; }
                    }
                    if (ok) return true;
                }
            }
        }
    }
    return false;
}
static bool check_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 22) return false;
static bool check_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 22) return false;
    off_t fsz = st.st_size;
    size_t tlen = fsz > 66000 ? 66000 : (size_t)fsz;
    uint8_t* tail = (uint8_t*)malloc(tlen);
    if (!tail) return false;
    if (pread(fd, tail, tlen, fsz - (off_t)tlen) != (ssize_t)tlen) { free(tail); return false; }

    off_t cd_off = -1; uint32_t cd_sz = 0; uint16_t cd_ent = 0;
    for (ssize_t i = (ssize_t)tlen - 22; i >= 0; i--) {
        if (read_le32(tail + i) == 0x06054b50) {
            cd_ent = read_le16(tail + i + 10);
            cd_sz = read_le32(tail + i + 12);
            cd_off = (off_t)read_le32(tail + i + 16);
            break;
        }
    }
    free(tail);
    if (cd_off < 0 || cd_sz == 0 || cd_off + (off_t)cd_sz > fsz) return false;

    uint8_t* cd = (uint8_t*)malloc(cd_sz);
    if (!cd) return false;
    if (pread(fd, cd, cd_sz, cd_off) != (ssize_t)cd_sz) { free(cd); return false; }

    bool blocked = false;
    size_t pos = 0;
    for (uint16_t e = 0; e < cd_ent && pos + 46 <= cd_sz; e++) {
        if (read_le32(cd + pos) != 0x02014b50) break;
        uint16_t method = read_le16(cd + pos + 10);
        uint32_t csz = read_le32(cd + pos + 20);
        uint32_t usz = read_le32(cd + pos + 24);
        uint16_t fnl = read_le16(cd + pos + 28);
        uint16_t exl = read_le16(cd + pos + 30);
        uint16_t cml = read_le16(cd + pos + 32);
        off_t lhoff = (off_t)read_le32(cd + pos + 42);
        if (pos + 46 + fnl > cd_sz) break;
        if (fnl == 19 && memcmp(cd + pos + 46, "AndroidManifest.xml", 19) == 0) {
            uint8_t* lh = (uint8_t*)malloc(30);
            if (lh && pread(fd, lh, 30, lhoff) == 30 && read_le32(lh) == 0x04034b50) {
                off_t doff = lhoff + 30 + read_le16(lh + 26) + read_le16(lh + 28);
                uint8_t* cbuf = (uint8_t*)malloc(csz);
                if (cbuf && pread(fd, cbuf, csz, doff) == (ssize_t)csz) {
                    if (method == 0) blocked = matches_pkg(cbuf, csz);
                    else if (method == 8 && usz > 0 && usz <= 2 * 1024 * 1024) {
                        uint8_t* ubuf = (uint8_t*)malloc(usz);
                        if (ubuf) {
                            z_stream strm; memset(&strm, 0, sizeof(strm));
                            strm.next_in = cbuf; strm.avail_in = csz;
                            strm.next_out = ubuf; strm.avail_out = usz;
                            if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                                int r = inflate(&strm, Z_FINISH);
                                if (r == Z_STREAM_END || r == Z_OK) blocked = matches_pkg(ubuf, strm.total_out);
                                inflateEnd(&strm);
                            }
                            free(ubuf);
                        }
                    }
                }
                free(cbuf);
            }
            free(lh);
            break;
        }
        pos += 46 + fnl + exl + cml;
                            free(ubuf);
                        }
                    }
                }
                free(cbuf);
            }
            free(lh);
            break;
        }
        pos += 46 + fnl + exl + cml;
    }
    free(cd);
    return blocked;
}

int main(int argc, char** argv) {
    if (argc < 2) return 1;
    int fd = open(*(argv + 1), O_RDONLY);
    if (fd < 0) return 1;
    bool blocked = check_fd(fd);
    close(fd);
    return blocked ? 0 : 1;
}
