/*
 *  Author: Halloweeks.
 *  Date: 2023-11-03.
 *  Description: Extract pubg mobile pak contents.
 *  Note: This program does not support PUBG Mobile 1.1.0+ due to real encryption.
 *  GitHub: https://github.com/halloweeks/pubg-mobile-unpacker
*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#ifdef _WIN32
  // Windows / MinGW
  #include <io.h>
  #include <fcntl.h>
  #include <sys/types.h>
  #include <sys/stat.h>
  #include <direct.h>   // _mkdir
  #include <unistd.h>   // read/write/close from mingw
  #ifndef O_BINARY
    #define O_BINARY 0
  #endif
    // ssize_t is provided by modern MinGW/MSVC headers; do not redefine here to
    // avoid conflicts with system headers (see mingw's corecrt.h).
#else
  // POSIX / Linux
  #include <unistd.h>
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <sys/types.h>
  #ifndef O_BINARY
    #define O_BINARY 0
  #endif
#endif

#include <zlib.h>
#include <zstd.h>
#include <iconv.h>

// ---- Deobfuscation Keys ----
#define OFFSET_KEY 0xA6D17AB4D4783A41ULL
#define SIZE_KEY   0x1FFBEE0AB84D0C43ULL

#define CHUNK_SIZE 65536

// ---- Packed Structures ----
#if defined(_MSC_VER)
  #define PACKED
  #pragma pack(push, 1)
#else
  #define PACKED __attribute__((packed))
#endif

typedef struct PACKED {
    uint8_t  encrypted;
    uint32_t magic;
    uint32_t version;
    uint8_t  hash[20];
    uint64_t size;
    uint64_t offset;
} PakInfo;

typedef struct PACKED {
    uint64_t CompressedStart;
    uint64_t CompressedEnd;
} CompressionBlock;

#if defined(_MSC_VER)
  #pragma pack(pop)
#endif

// ---- Helpers ----
static void DecryptData(uint8_t *data, uint32_t size) {
    for (uint32_t i = 0; i < size; i++) data[i] ^= 0x79u;
}

// Cross-platform pread wrapper
static ssize_t pread_compat(int fd, void *buf, size_t count, uint64_t offset) {
#ifdef _WIN32
    // Save current position
    int64_t old = _lseeki64(fd, 0, SEEK_CUR);
    if (old == -1) return -1;
    if (_lseeki64(fd, (int64_t)offset, SEEK_SET) == -1) return -1;
    ssize_t r = read(fd, buf, (unsigned int)count);
    // best-effort restore
    _lseeki64(fd, old, SEEK_SET);
    return r;
#else
    // POSIX pread
    return pread(fd, buf, count, (off_t)offset);
#endif
}

// Create parent dirs and open file
static int create_file(const char *fullPath) {
    const char *lastSlash = strrchr(fullPath, '/');
#ifdef _WIN32
    // also consider backslash in input (just in case)
    const char *lastBack = strrchr(fullPath, '\\');
    if (!lastSlash || (lastBack && lastBack > lastSlash)) lastSlash = lastBack;
#endif

    if (lastSlash != NULL) {
        size_t length = (size_t)(lastSlash - fullPath);
        char path[1024];
        if (length >= sizeof(path)) {
            fprintf(stderr, "Path too long.\n");
            return -1;
        }
        memcpy(path, fullPath, length);
        path[length] = '\0';

        char *saveptr = NULL;
        char *token = strtok_r(path, "/\\", &saveptr);
        char currentPath[1024] = "";
        while (token != NULL) {
            if (currentPath[0] != '\0') {
#ifdef _WIN32
                strncat(currentPath, "\\", sizeof(currentPath) - strlen(currentPath) - 1);
#else
                strncat(currentPath, "/", sizeof(currentPath) - strlen(currentPath) - 1);
#endif
            }
            strncat(currentPath, token, sizeof(currentPath) - strlen(currentPath) - 1);

#ifdef _WIN32
            // Windows mkdir takes 1 arg
            _mkdir(currentPath);
#else
            // POSIX mkdir takes mode
            mkdir(currentPath, 0777);
#endif
            token = strtok_r(NULL, "/\\", &saveptr);
        }
    }

#ifdef _WIN32
    return open(fullPath, O_WRONLY | O_CREAT | O_TRUNC | O_BINARY, 0644);
#else
    return open(fullPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
#endif
}

// zlib inflate helper
static int32_t zlib_decompress(uint8_t *CompressedData, uint32_t CompressedSize,
                               uint8_t *DecompressedData, uint32_t DecompressedSize) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.avail_in  = CompressedSize;
    strm.next_in   = CompressedData;
    strm.avail_out = DecompressedSize;
    strm.next_out  = DecompressedData;

    if (inflateInit(&strm) != Z_OK) {
        fprintf(stderr, "Failed to initialize zlib.\n");
        return -1;
    }
    int ret = inflate(&strm, Z_FINISH);
    inflateEnd(&strm);

    if (ret != Z_STREAM_END) {
        fprintf(stderr, "Failed to decompress data (zlib).\n");
        return -1;
    }
    return (int32_t)(DecompressedSize - strm.avail_out);
}

// index read cursor
static uint64_t current_index_offset = 0;
static void read_data(void *dst, const uint8_t *src, size_t len) {
    memcpy(dst, src + current_index_offset, len);
    current_index_offset += len;
}

static int unicode_to_utf8(const char *input, size_t input_len, char *output, size_t output_len) {
    iconv_t conv = iconv_open("UTF-8", "UTF-16LE");
    if (conv == (iconv_t)-1) {
        perror("iconv_open");
        return -1;
    }
    char *in_buf  = (char *)input;
    char *out_buf = output;
    size_t in_left  = input_len;
    size_t out_left = output_len;

    size_t res = iconv(conv, &in_buf, &in_left, &out_buf, &out_left);
    if (res == (size_t)-1) {
        perror("iconv");
        iconv_close(conv);
        return -1;
    }
    iconv_close(conv);
    // ensure null-termination
    if (out_left > 0) *out_buf = '\0';
    return 0;
}

int main(int argc, const char *argv[]) {
    clock_t start = clock();
    PakInfo info;
    CompressionBlock Block[500];

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <pak_file>\n", argv[0]);
        return 1;
    }

    if (access(argv[1], F_OK) == -1) {
        fprintf(stderr, "Input %s file does not exist.\n", argv[1]);
        return 1;
    }

#ifdef _WIN32
    int PakFile = open(argv[1], O_RDONLY | O_BINARY);
#else
    int PakFile = open(argv[1], O_RDONLY);
#endif
    if (PakFile == -1) {
        fprintf(stderr, "Unable to open %s\n", argv[1]);
        return 1;
    }

    if (lseek(PakFile, -45, SEEK_END) == -1) {
        fprintf(stderr, "Failed to seek file position.\n");
        close(PakFile);
        return 1;
    }

    if (read(PakFile, &info, 45) != 45) {
        fprintf(stderr, "Failed to read pak header at -45\n");
        close(PakFile);
        return 1;
    }

    if (info.version > 7) {
        fprintf(stderr, "This pak version is unsupported!\n");
        close(PakFile);
        return 1;
    }

    // deobfuscation
    info.offset    ^= OFFSET_KEY;
    info.size      ^= SIZE_KEY;
    info.encrypted ^= 0x01;

    if (info.size > 52428800ULL) { // > 50MB
        fprintf(stderr, "Index data size is not compatible.\n");
        close(PakFile);
        return 1;
    }

    uint8_t *IndexData = (uint8_t*)malloc((size_t)info.size);
    if (!IndexData) {
        fprintf(stderr, "Memory allocation failed.\n");
        close(PakFile);
        return 1;
    }

    if (pread_compat(PakFile, IndexData, (size_t)info.size, info.offset) != (ssize_t)info.size) {
        fprintf(stderr, "Failed to load index data\n");
        free(IndexData);
        close(PakFile);
        return 1;
    }

    if (info.encrypted) {
        DecryptData(IndexData, (uint32_t)info.size);
    }

    uint32_t MountPointLength = 0;
    char     MountPoint[1024] = {0};
    int      NumOfEntry = 0;
    int32_t  FilenameSize = 0;
    char     Filename[1024] = {0};
    char     fname[1024] = {0};
    uint8_t  FileHash[20];
    uint64_t FileOffset = 0;
    uint64_t FileSize   = 0;
    int      CompressionMethod = 0;
    uint64_t CompressedLength = 0;
    size_t   DecompressLength = 0;
    uint8_t  Dummy[21];
    int      NumOfBlocks = 0;
    uint8_t  Encrypted = 0;
    uint32_t CompressedBlockSize = 0;

    uint8_t CompressedData[CHUNK_SIZE];
    uint8_t DecompressedData[CHUNK_SIZE];

    printf("offset\t\t\tfilesize\t\tfilename\n");
    printf("-------------------------------------------------------------\n");

    read_data(&MountPointLength, IndexData, 4);
    if (MountPointLength >= sizeof(MountPoint)) {
        fprintf(stderr, "MountPoint too long\n");
        free(IndexData);
        close(PakFile);
        return 1;
    }
    if (MountPointLength > 0) {
        read_data(MountPoint, IndexData, MountPointLength);
        MountPoint[MountPointLength] = '\0';
    }
    read_data(&NumOfEntry, IndexData, 4);

    for (uint32_t Files = 0; Files < (uint32_t)NumOfEntry; Files++) {
        memset(Filename, 0, sizeof(Filename));
        read_data(&FilenameSize, IndexData, 4);

        if (FilenameSize > 0 && FilenameSize < (int32_t)sizeof(Filename)) {
            read_data(Filename, IndexData, (size_t)FilenameSize);
            // ensure null-terminated
            Filename[FilenameSize] = '\0';
        } else {
            // UTF-16LE -> UTF-8
            int32_t ulen = -FilenameSize * 2;
            if (ulen > (int32_t)sizeof(fname)) ulen = (int32_t)sizeof(fname);
            read_data(fname, IndexData, (size_t)ulen);
            unicode_to_utf8(fname, (size_t)ulen, Filename, sizeof(Filename));
        }

        read_data(FileHash, IndexData, 20);
        read_data(&FileOffset, IndexData, 8);
        read_data(&FileSize,   IndexData, 8);
        read_data(&CompressionMethod, IndexData, 4);
        read_data(&CompressedLength,  IndexData, 8);
        read_data(Dummy, IndexData, 21);

        if (CompressionMethod != 0) {
            read_data(&NumOfBlocks, IndexData, 4);
            for (int x = 0; x < NumOfBlocks; x++) {
                read_data(&Block[x].CompressedStart, IndexData, 8);
                read_data(&Block[x].CompressedEnd,   IndexData, 8);
            }
        } else {
            NumOfBlocks = 0;
        }

        read_data(&CompressedBlockSize, IndexData, 4);
        read_data(&Encrypted, IndexData, 1);

        int OutFile = create_file(Filename);
        if (OutFile == -1) {
            fprintf(stderr, "Failed to open output file: %s\n", Filename);
            continue;
        }

        if (NumOfBlocks > 0) {
            for (int x = 0; x < NumOfBlocks; x++) {
                uint64_t cstart = Block[x].CompressedStart;
                uint64_t cend   = Block[x].CompressedEnd;
                size_t csize    = (size_t)(cend - cstart);

                if (csize > CHUNK_SIZE) {
                    fprintf(stderr, "Compressed chunk too large: %zu\n", csize);
                    continue;
                }

                if (pread_compat(PakFile, CompressedData, csize, cstart) != (ssize_t)csize) {
                    fprintf(stderr, "Failed to read compressed chunk at %llx\n", (unsigned long long)cstart);
                    continue;
                }

                if (Encrypted) {
                    DecryptData(CompressedData, (uint32_t)csize);
                }

                if (CompressionMethod == 1) {
                    int32_t outlen = zlib_decompress(CompressedData, (uint32_t)csize, DecompressedData, CHUNK_SIZE);
                    if (outlen < 0) {
                        fprintf(stderr, "Zlib decompression failed\n");
                        continue;
                    }
                    DecompressLength = (size_t)outlen;
                } else if (CompressionMethod == 6) {
                    size_t outlen = ZSTD_decompress(DecompressedData, CHUNK_SIZE, CompressedData, csize);
                    if (ZSTD_isError(outlen)) {
                        fprintf(stderr, "ZSTD decompression failed: %s\n", ZSTD_getErrorName(outlen));
                        continue;
                    }
                    DecompressLength = outlen;
                } else {
                    fprintf(stderr, "Unknown compression method %d\n", CompressionMethod);
                    close(OutFile);
                    OutFile = -1;
                    break;
                }

                if (write(OutFile, DecompressedData, DecompressLength) != (ssize_t)DecompressLength) {
                    fprintf(stderr, "Error writing to output file\n");
                }
                printf("%016llx %llu\t%s\n",
                       (unsigned long long)cstart,
                       (unsigned long long)DecompressLength,
                       Filename);
            }
        } else {
            // Uncompressed
            uint64_t cur = FileOffset + 74;
#ifdef _WIN32
            if (_lseeki64(PakFile, (int64_t)cur, SEEK_SET) == -1) {
                fprintf(stderr, "seek failed\n");
                close(OutFile);
                continue;
            }
#else
            if (lseek(PakFile, (off_t)cur, SEEK_SET) == (off_t)-1) {
                fprintf(stderr, "seek failed\n");
                close(OutFile);
                continue;
            }
#endif
            while (FileSize > 0) {
                size_t toRead = (FileSize < CHUNK_SIZE) ? (size_t)FileSize : CHUNK_SIZE;
                ssize_t bytesRead = read(PakFile, DecompressedData, toRead);
                if (bytesRead <= 0) {
                    fprintf(stderr, "Error reading from file\n");
                    break;
                }

                if (Encrypted) {
                    DecryptData(DecompressedData, (uint32_t)bytesRead);
                }

                ssize_t bytesWritten = write(OutFile, DecompressedData, (size_t)bytesRead);
                if (bytesWritten != bytesRead) {
                    fprintf(stderr, "Error writing to output file\n");
                    break;
                }

                FileSize -= (uint64_t)bytesRead;
                printf("%016llx %zd\t%s\n",
                       (unsigned long long)cur,
                       bytesWritten,
                       Filename);
                cur += (uint64_t)bytesRead;
            }
        }

        if (OutFile != -1) close(OutFile);
    }

    free(IndexData);
    close(PakFile);

    clock_t end = clock();
    double secs = (double)(end - start) / CLOCKS_PER_SEC;
    printf("\n%d files found in %.3f seconds\n", NumOfEntry, secs);
    return 0;
}
