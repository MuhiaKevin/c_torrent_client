// ---------------------------------------------------------------------------
// BitTorrent client (Linux)
//
// Build:  gcc -O2 -Wall -Wextra -pthread -o torrent bittorrent.c -lcrypto
// Usage:  ./torrent <file.torrent> [output_dir]      (output_dir defaults to /tmp)
// ---------------------------------------------------------------------------
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "arena.h"

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef size_t   usize;

typedef int8_t   i8;
typedef int16_t  i16;
typedef int32_t  i32;
typedef int64_t  i64;
typedef ssize_t  isize;

typedef int socket_t;
#define INVALID_SOCKET_VALUE (-1)
#define close_socket close

#define TRUE  1
#define FALSE 0

// Macros for defining size
#define KB(x) ((size_t)(x) * 1024ULL)
#define MB(x) (KB(x) * 1024ULL)
#define GB(x) (MB(x) * 1024ULL)

// Protocol constants
#define PROTOCOL_ID 0x41727101980LL  // Magic constant for UDP trackers
#define ACTION_CONNECT  0
#define ACTION_ANNOUNCE 1
#define ACTION_SCRAPE   2
#define ACTION_ERROR    3

// Peer protocol constants
#define HANDSHAKE_LENGTH 68
#define BLOCK_SIZE 16384  // 16 KB blocks
#define REQUEST_TIMEOUT 30

// Tuning
#define NUM_WORKERS       4     // max concurrent peer connections
#define MAX_BCODE_DEPTH   64    // nesting limit for the bencode parser
#define PEER_IO_TIMEOUT   15    // seconds, SO_RCVTIMEO / SO_SNDTIMEO
#define PEER_CONNECT_TIMEOUT 5  // seconds
#define UNCHOKE_TIMEOUT   60    // seconds to wait for an unchoke

typedef struct BcodeNode BcodeNode;

typedef struct {
    char path[1024]; // full path: output_dir/name/subdir/file.bin
    u64 offset;      // byte offset of this file's start in the global stream
    u64 length;
    int fd;
} FileEntry;

typedef struct {
    FileEntry *files;
    usize count;
} FileMap;

// Connect request/response
typedef struct {
    u64 protocol_id;  // 0x41727101980
    u32 action;       // 0 for connect
    u32 transaction_id;
} __attribute__((packed)) ConnectRequest;

typedef struct {
    u32 action;       // 0 for connect
    u32 transaction_id;
    u64 connection_id;
} __attribute__((packed)) ConnectResponse;

// Announce request/response
typedef struct {
    u64 connection_id;
    u32 action;       // 1 for announce
    u32 transaction_id;
    u8  info_hash[20];
    u8  peer_id[20];
    u64 downloaded;
    u64 left;
    u64 uploaded;
    u32 event;        // 0: none, 1: completed, 2: started, 3: stopped
    u32 ip_address;   // 0 for default
    u32 key;          // random
    i32 num_want;     // -1 for default
    u16 port;         // your listening port
} __attribute__((packed)) AnnounceRequest;

typedef struct {
    u32 action;       // 1 for announce
    u32 transaction_id;
    u32 interval;     // seconds to wait before re-announcing
    u32 leechers;
    u32 seeders;
} __attribute__((packed)) AnnounceResponse;

typedef struct {
    u32 ip;
    u16 port;
} __attribute__((packed)) Peer;

typedef struct {
    const char *file_name;
    u8 *data;
    size_t len;
} Buffer;

typedef enum {
    BCODE_INT,
    BCODE_STRING,
    BCODE_LIST,
    BCODE_DICT
} BcodeType;

const char *bcode_type_to_string(BcodeType type) {
    switch (type) {
        case BCODE_INT:    return "INT";
        case BCODE_STRING: return "STRING";
        case BCODE_LIST:   return "LIST";
        case BCODE_DICT:   return "DICT";
        default:           return "UNKNOWN";
    }
}

// *****************
// HELPER FUNCTIONS
// *****************

// Random bytes from the kernel; falls back to rand() only if /dev/urandom fails.
static void random_bytes(void *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t got = fread(out, 1, n, f);
        fclose(f);
        if (got == n) return;
    }
    u8 *o = out;
    for (size_t i = 0; i < n; i++) o[i] = (u8)rand();
}

// SHA-1 through the EVP interface (SHA1() is deprecated in OpenSSL 3).
static void sha1_digest(const u8 *data, size_t len, u8 out[20]) {
    unsigned int outlen = 0;
    if (!EVP_Digest(data, len, out, &outlen, EVP_sha1(), NULL))
        memset(out, 0, 20);
}

void peer_ip_to_str(const Peer *peer, char ip_str[16]) {
    u32 ip = ntohl(peer->ip);

    snprintf(ip_str, 16, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF,
             (ip >> 16) & 0xFF,
             (ip >> 8) & 0xFF,
             ip & 0xFF);
}

void print_peers(Peer *peers, size_t peer_count) {
    printf("\nReceived %zu peers:\n", peer_count);
    for (size_t i = 0; i < peer_count; i++) {
        char ip[16];
        peer_ip_to_str(&peers[i], ip);
        printf("  %s:%u\n", ip, ntohs(peers[i].port));
    }
}

void print_bcode_type(BcodeType type) {
    printf("%s\n", bcode_type_to_string(type));
}

struct BcodeNode {
    BcodeType type;
    size_t start_offset;
    size_t end_offset;

    union {
        i64 int_val;
        struct {
            u8 *data;
            size_t len;
        } string_val;
        struct {
            BcodeNode **items;
            size_t count;
        } list_val;
        struct {
            BcodeNode **keys;
            BcodeNode **values;
            size_t count;
        } dict_val;
    };
};

typedef struct {
    u8 data[20];
} piece_hash;

// different states of a piece
typedef enum {
    PIECE_MISSING,
    PIECE_DOWNLOADING,
    PIECE_DOWNLOADED,
    PIECE_VERIFIED,
} PieceState;

// track information on a piece
typedef struct {
    u32 index;
    PieceState state;
    usize size;
} Piece;

typedef struct {
    Piece     *pieces;
    usize      num_pieces;
    u32        piece_length;
    u64        total_size;

    piece_hash *piece_hashes;

    char       output_path[1024];
    bool       is_multi_file;
    bool       had_existing_data;   // output file(s) existed before we opened them

    // Single-file (-1 when multi-file)
    int        output_fd;

    // Multi-file
    FileMap    file_map;

    BcodeNode *files_list;

    pthread_mutex_t lock;
    pthread_cond_t  piece_done;
    atomic_int      stop_flag;
    atomic_int      active_downloads;
    atomic_size_t   next_peer;      // next unclaimed index into the peer list
} DownloadState;

typedef struct {
    socket_t sock;
    char ip[16];
    u16 port;

    // Connection state
    u32 am_choking;
    u32 am_interested;
    u32 peer_choking;
    u32 peer_interested;

    u8 *bitfield;
    usize bitfield_len;

    time_t last_message_time;
} PeerConnection;

// Parser state
typedef struct {
    const u8 *data;
    size_t pos;
    size_t len;
    Arena *arena;
    int depth;
} Parser;

// Torrent struct
typedef struct {
    u8 *announce;
    u8 info_hash[20];
    u8 *name;
    piece_hash *pieceHashes;
    usize piece_length;
    usize length;               // total payload size in bytes
    BcodeNode *announce_list;
    u32 num_pieces;
} TorrentFile;

// Forward declaration
BcodeNode *parse_value(Parser *p);

// Parse integer: i<number>e
BcodeNode *parse_int(Parser *p) {
    p->pos++; // skip 'i'

    if (p->pos >= p->len) {
        fprintf(stderr, "Integer not terminated\n");
        return NULL;
    }

    i64 val = 0;
    int negative = 0;
    int digits = 0;

    if (p->data[p->pos] == '-') {
        negative = 1;
        p->pos++;
    }

    while (p->pos < p->len && p->data[p->pos] != 'e') {
        u8 c = p->data[p->pos];
        if (!isdigit(c)) {
            fprintf(stderr, "Invalid integer\n");
            return NULL;
        }
        int d = c - '0';
        if (val > (INT64_MAX - d) / 10) {
            fprintf(stderr, "Integer overflow\n");
            return NULL;
        }
        val = val * 10 + d;
        digits++;
        p->pos++;
    }

    if (digits == 0) {
        fprintf(stderr, "Empty integer\n");
        return NULL;
    }

    if (p->pos >= p->len || p->data[p->pos] != 'e') {
        fprintf(stderr, "Integer not terminated\n");
        return NULL;
    }

    p->pos++; // skip 'e'

    BcodeNode *node = arena_alloc(p->arena, sizeof(BcodeNode));
    if (!node) return NULL;
    node->type = BCODE_INT;
    node->int_val = negative ? -val : val;
    return node;
}

// Parse string: <length>:<data>
BcodeNode *parse_string(Parser *p) {
    size_t len = 0;

    while (p->pos < p->len && isdigit(p->data[p->pos])) {
        size_t d = (size_t)(p->data[p->pos] - '0');
        if (len > (SIZE_MAX - d) / 10) {
            fprintf(stderr, "String length overflow\n");
            return NULL;
        }
        len = len * 10 + d;
        p->pos++;
    }

    if (p->pos >= p->len || p->data[p->pos] != ':') {
        fprintf(stderr, "Invalid string format\n");
        return NULL;
    }

    p->pos++; // skip ':'

    // pos <= len here, so this subtraction cannot wrap
    if (len > p->len - p->pos) {
        fprintf(stderr, "String length exceeds buffer\n");
        return NULL;
    }

    BcodeNode *node = arena_alloc(p->arena, sizeof(BcodeNode));
    if (!node) return NULL;
    node->type = BCODE_STRING;
    node->string_val.len = len;
    node->string_val.data = arena_alloc(p->arena, len + 1);
    if (!node->string_val.data) return NULL;
    memcpy(node->string_val.data, p->data + p->pos, len);
    node->string_val.data[len] = '\0';

    p->pos += len;
    return node;
}

// Parse list: l<items>e
BcodeNode *parse_list(Parser *p) {
    p->pos++; // skip 'l'

    BcodeNode *node = arena_alloc(p->arena, sizeof(BcodeNode));
    if (!node) return NULL;
    node->type = BCODE_LIST;
    node->list_val.count = 0;

    size_t capacity = 4;
    node->list_val.items = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
    if (!node->list_val.items) return NULL;

    while (p->pos < p->len && p->data[p->pos] != 'e') {
        if (node->list_val.count >= capacity) {
            capacity *= 2;
            BcodeNode **new_items = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
            if (!new_items) return NULL;
            memcpy(new_items, node->list_val.items, node->list_val.count * sizeof(BcodeNode *));
            node->list_val.items = new_items;
        }

        BcodeNode *item = parse_value(p);
        if (!item) return NULL;

        node->list_val.items[node->list_val.count++] = item;
    }

    if (p->pos >= p->len || p->data[p->pos] != 'e') {
        fprintf(stderr, "List not terminated\n");
        return NULL;
    }

    p->pos++; // skip 'e'
    return node;
}

// Parse dictionary: d<key><value>...e
BcodeNode *parse_dict(Parser *p) {
    p->pos++; // skip 'd'

    BcodeNode *node = arena_alloc(p->arena, sizeof(BcodeNode));
    if (!node) return NULL;
    node->type = BCODE_DICT;
    node->dict_val.count = 0;

    size_t capacity = 4;
    node->dict_val.keys   = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
    node->dict_val.values = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
    if (!node->dict_val.keys || !node->dict_val.values) return NULL;

    while (p->pos < p->len && p->data[p->pos] != 'e') {
        if (node->dict_val.count >= capacity) {
            capacity *= 2;
            BcodeNode **new_keys = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
            BcodeNode **new_vals = arena_alloc(p->arena, capacity * sizeof(BcodeNode *));
            if (!new_keys || !new_vals) return NULL;
            memcpy(new_keys, node->dict_val.keys,   node->dict_val.count * sizeof(BcodeNode *));
            memcpy(new_vals, node->dict_val.values, node->dict_val.count * sizeof(BcodeNode *));
            node->dict_val.keys = new_keys;
            node->dict_val.values = new_vals;
        }

        BcodeNode *key = parse_value(p);
        if (!key || key->type != BCODE_STRING) {
            fprintf(stderr, "Dictionary key must be string\n");
            return NULL;
        }

        BcodeNode *value = parse_value(p);
        if (!value) return NULL;

        node->dict_val.keys[node->dict_val.count] = key;
        node->dict_val.values[node->dict_val.count] = value;
        node->dict_val.count++;
    }

    if (p->pos >= p->len || p->data[p->pos] != 'e') {
        fprintf(stderr, "Dictionary not terminated\n");
        return NULL;
    }

    p->pos++; // skip 'e'
    return node;
}

// Record position in parse_value before dispatching
BcodeNode *parse_value(Parser *p) {
    if (p->pos >= p->len) return NULL;

    if (p->depth >= MAX_BCODE_DEPTH) {
        fprintf(stderr, "Bencode nesting too deep\n");
        return NULL;
    }
    p->depth++;

    size_t start = p->pos;
    u8 c = p->data[p->pos];
    BcodeNode *node = NULL;

    if (c == 'i') node = parse_int(p);
    else if (c == 'l') node = parse_list(p);
    else if (c == 'd') node = parse_dict(p);
    else if (isdigit(c)) node = parse_string(p);

    p->depth--;

    if (node) {
        node->start_offset = start;
        node->end_offset = p->pos;  // parser has advanced past the node
    }

    return node;
}

// Helper: Find value in dictionary
BcodeNode *dict_get(BcodeNode *dict, const char *key) {
    if (!dict || dict->type != BCODE_DICT) return NULL;

    for (size_t i = 0; i < dict->dict_val.count; i++) {
        BcodeNode *k = dict->dict_val.keys[i];
        if (k->type == BCODE_STRING &&
            strcmp((char *)k->string_val.data, key) == 0) {
            return dict->dict_val.values[i];
        }
    }
    return NULL;
}

void print_single_hash(u8 *hash_ptr) {  // hash_ptr points to start of one 20-byte hash
    for (int j = 0; j < 20; j++) {
        printf("%02x", hash_ptr[j]);
    }
    printf("\n");
}

piece_hash *split_pieces(BcodeNode *root, Arena *arena, TorrentFile *torrent_file) {
    BcodeNode *info = dict_get(root, "info");
    if (!info || info->type != BCODE_DICT) return NULL;

    BcodeNode *pieces = dict_get(info, "pieces");
    if (!pieces || pieces->type != BCODE_STRING) return NULL;

    const size_t hash_len = 20;
    if (pieces->string_val.len == 0 || pieces->string_val.len % hash_len != 0) {
        fprintf(stderr, "Invalid 'pieces' length\n");
        return NULL;
    }
    size_t num_hashes = pieces->string_val.len / hash_len;

    // FIX: each element is a piece_hash (20 bytes), NOT a pointer (8 bytes)
    piece_hash *pieces_buffer = arena_alloc(arena, sizeof(piece_hash) * num_hashes);
    if (!pieces_buffer) return NULL;

    for (size_t i = 0; i < num_hashes; i++) {
        memcpy(pieces_buffer[i].data, pieces->string_val.data + i * hash_len, hash_len);
    }

    torrent_file->num_pieces = (u32)num_hashes;
    return pieces_buffer;
}

// Pretty print for debugging
void print_bcode(BcodeNode *node, int indent) {
    if (!node) return;

    for (int i = 0; i < indent; i++) printf("  ");

    switch (node->type) {
        case BCODE_INT:
            printf("int: %lld\n", (long long)node->int_val);
            break;
        case BCODE_STRING:
            printf("string(%zu): ", node->string_val.len);
            for (size_t i = 0; i < node->string_val.len && i < 50; i++) {
                u8 c = node->string_val.data[i];
                putchar(isprint(c) ? c : '.');
            }
            printf("\n");
            break;
        case BCODE_LIST:
            printf("list[%zu]:\n", node->list_val.count);
            for (size_t i = 0; i < node->list_val.count; i++) {
                print_bcode(node->list_val.items[i], indent + 1);
            }
            break;
        case BCODE_DICT:
            printf("dict[%zu]:\n", node->dict_val.count);
            for (size_t i = 0; i < node->dict_val.count; i++) {
                for (int j = 0; j < indent + 1; j++) printf("  ");
                printf("key: ");
                if (node->dict_val.keys[i]->type == BCODE_STRING) {
                    printf("%s\n", node->dict_val.keys[i]->string_val.data);
                }
                print_bcode(node->dict_val.values[i], indent + 2);
            }
            break;
    }
}

Buffer read_entire_file(const char *path, Arena *arena) {
    Buffer buf = {0};

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror("open");
        return buf;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("fstat");
        close(fd);
        return buf;
    }

    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "Not a regular file\n");
        close(fd);
        return buf;
    }

    buf.len = (size_t)st.st_size;
    buf.file_name = path;
    buf.data = arena_alloc(arena, buf.len);
    if (!buf.data) {
        fprintf(stderr, "Arena too small for torrent file\n");
        close(fd);
        return (Buffer){0};
    }

    ssize_t total = 0;
    while (total < (ssize_t)buf.len) {
        ssize_t n = read(fd, buf.data + total, buf.len - total);

        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            perror("read");
            close(fd);
            return (Buffer){0};
        }
        total += n;
    }

    close(fd);
    return buf;
}

void print_ascii(const u8 *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        u8 c = data[i];
        putchar(isprint(c) ? c : '.');
    }
    putchar('\n');
}

void hexdump_ascii(const u8 *data, size_t len) {
    for (size_t i = 0; i < len; i += 16) {
        printf("%08zx  ", i);

        for (size_t j = 0; j < 16; j++) {
            if (i + j < len)
                printf("%02x ", data[i + j]);
            else
                printf("   ");
        }

        printf(" |");

        for (size_t j = 0; j < 16; j++) {
            if (i + j < len) {
                u8 c = data[i + j];
                putchar(isprint(c) ? c : '.');
            }
        }
        printf("|\n");
    }
}

void calculate_info_hash(BcodeNode *info, const u8 *source_bytes, u8 hash[20]) {
    memset(hash, 0, 20);
    size_t len = info->end_offset - info->start_offset;
    sha1_digest(source_bytes + info->start_offset, len, hash);
}

// Generate a peer ID: "-GF0001-" + 12 random digits
void generate_peer_id(u8 peer_id[20]) {
    memcpy(peer_id, "-GF0001-", 8);
    u8 rnd[12];
    random_bytes(rnd, sizeof(rnd));
    for (int i = 0; i < 12; i++) {
        peer_id[8 + i] = (u8)('0' + (rnd[i] % 10));
    }
}

TorrentFile buildTorrentFile(Buffer *torrent, BcodeNode *root, Arena *arena) {
    TorrentFile torrentFile = {0};

    BcodeNode *announce = dict_get(root, "announce");
    if (announce && announce->type == BCODE_STRING) {
        torrentFile.announce = announce->string_val.data;
    }

    BcodeNode *info = dict_get(root, "info");
    if (info && info->type == BCODE_DICT) {

        calculate_info_hash(info, torrent->data, torrentFile.info_hash);

        BcodeNode *name = dict_get(info, "name");
        if (name && name->type == BCODE_STRING) {
            torrentFile.name = name->string_val.data;
        }

        BcodeNode *piece_length = dict_get(info, "piece length");
        if (piece_length && piece_length->type == BCODE_INT && piece_length->int_val > 0) {
            torrentFile.piece_length = (usize)piece_length->int_val;
        }

        // Total payload size: single-file "length", or the sum over "files"
        BcodeNode *len = dict_get(info, "length");
        if (len && len->type == BCODE_INT && len->int_val >= 0) {
            torrentFile.length = (usize)len->int_val;
        } else {
            BcodeNode *files = dict_get(info, "files");
            if (files && files->type == BCODE_LIST) {
                for (size_t i = 0; i < files->list_val.count; i++) {
                    BcodeNode *l = dict_get(files->list_val.items[i], "length");
                    if (l && l->type == BCODE_INT && l->int_val >= 0)
                        torrentFile.length += (usize)l->int_val;
                }
            }
        }
    }

    BcodeNode *announce_list = dict_get(root, "announce-list");
    if (announce_list && announce_list->type != BCODE_LIST) announce_list = NULL;

    torrentFile.pieceHashes = split_pieces(root, arena, &torrentFile);
    torrentFile.announce_list = announce_list;

    return torrentFile;
}

// 64-bit byte swap (host <-> network order)
static inline u64 swap64(u64 x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(x);
#else
    return x;
#endif
}

// Parse tracker URL
typedef struct {
    char host[256];
    int port;
} TrackerURL;

int wait_for_response(socket_t sock, int timeout_seconds) {
    fd_set readfs;
    struct timeval tv;

    FD_ZERO(&readfs);
    FD_SET(sock, &readfs);

    tv.tv_sec = timeout_seconds;
    tv.tv_usec = 0;

    int ret = select(sock + 1, &readfs, NULL, NULL, &tv);

    if (ret == 0) return 0;   // timeout
    if (ret < 0) return -1;   // error
    return 1;                 // ready
}

int parse_tracker_url(const char *url, TrackerURL *out) {
    // Expected format: udp://hostname:port/announce
    if (strncmp(url, "udp://", 6) != 0) {
        fprintf(stderr, "Not a UDP tracker URL\n");
        return -1;
    }

    const char *start = url + 6;

    const char *colon = strchr(start, ':');
    if (!colon) {
        fprintf(stderr, "Invalid tracker URL format\n");
        return -1;
    }

    size_t host_len = colon - start;

    if (host_len == 0 || host_len >= sizeof(out->host)) {
        fprintf(stderr, "Invalid hostname length\n");
        return -1;
    }

    memcpy(out->host, start, host_len);
    out->host[host_len] = '\0';

    out->port = atoi(colon + 1);
    if (out->port <= 0 || out->port > 65535) {
        fprintf(stderr, "Invalid port\n");
        return -1;
    }

    return 0;
}

// Random transaction ID
u32 random_transaction_id(void) {
    u32 v;
    random_bytes(&v, sizeof(v));
    return v;
}

// Step 1: Connect to tracker
int tracker_connect(socket_t sock, struct sockaddr_in *tracker_addr, u64 *connection_id) {
    const int max_retries = 5;
    int timeout = 5;

    // unlike TCP, UDP has no built-in retry, so we do it ourselves
    for (int attempt = 0; attempt < max_retries; attempt++) {
        ConnectRequest req = {0};
        req.protocol_id = swap64(PROTOCOL_ID);
        req.action = htonl(ACTION_CONNECT);
        u32 tx_id = random_transaction_id();
        req.transaction_id = htonl(tx_id);

        printf("Sending connect request...\n");
        if (sendto(sock, (char *)&req, sizeof(req), 0,
                   (struct sockaddr *)tracker_addr, sizeof(*tracker_addr)) < 0) {
            perror("sendto failed");
            return -1;
        }

        if (wait_for_response(sock, timeout) == 1) {
            ConnectResponse resp = {0};
            socklen_t addr_len = sizeof(*tracker_addr);
            ssize_t n = recvfrom(sock, (char *)&resp, sizeof(resp), 0,
                                 (struct sockaddr *)tracker_addr, &addr_len);

            if (n >= (ssize_t)sizeof(resp)) {
                resp.action = ntohl(resp.action);
                resp.transaction_id = ntohl(resp.transaction_id);
                resp.connection_id = swap64(resp.connection_id);

                if (resp.action == ACTION_CONNECT && resp.transaction_id == tx_id) {
                    *connection_id = resp.connection_id;
                    printf("Connected! Connection ID: %llx\n", (unsigned long long)*connection_id);
                    return 0;
                }
            } else {
                // FIX: a short/garbage packet now falls through to a retry instead of aborting
                fprintf(stderr, "Invalid connect response size\n");
            }
        }

        printf("Connect attempt failed\n");
        timeout *= 2;  // exponential backoff
    }

    fprintf(stderr, "Connect failed after retries\n");
    return -1;
}

// Step 2: Announce to tracker
int tracker_announce(socket_t sock, struct sockaddr_in *tracker_addr, u64 connection_id,
                     const u8 info_hash[20], const u8 peer_id[20], u64 left,
                     Peer **peers_out, size_t *peer_count_out, Arena *arena) {
    const int max_retries = 5;
    int timeout = 5;

    *peers_out = NULL;
    *peer_count_out = 0;

    for (int attempt = 0; attempt < max_retries; attempt++) {
        AnnounceRequest req = {0};
        req.connection_id = swap64(connection_id);
        req.action = htonl(ACTION_ANNOUNCE);

        u32 tx_id = random_transaction_id();
        req.transaction_id = htonl(tx_id);

        memcpy(req.info_hash, info_hash, 20);
        memcpy(req.peer_id, peer_id, 20);   // same ID we use with peers

        req.downloaded = 0;
        req.left = swap64(left);            // FIX: real bytes remaining, not 0 (0 means "seeder")
        req.uploaded = 0;
        req.event = htonl(2);               // 2 = started
        req.ip_address = 0;
        u32 key;
        random_bytes(&key, sizeof(key));
        req.key = key;                      // opaque random value, byte order irrelevant
        req.num_want = htonl(50);
        req.port = htons(6881);

        printf("Announce attempt %d (timeout=%d sec)\n", attempt + 1, timeout);

        printf("Sending announce request...\n");
        if (sendto(sock, (char *)&req, sizeof(req), 0,
                   (struct sockaddr *)tracker_addr, sizeof(*tracker_addr)) < 0) {
            perror("sendto failed");
            return -1;
        }

        if (wait_for_response(sock, timeout) == 1) {
            u8 buffer[2048];
            socklen_t addr_len = sizeof(*tracker_addr);
            ssize_t n = recvfrom(sock, (char *)buffer, sizeof(buffer), 0,
                                 (struct sockaddr *)tracker_addr, &addr_len);

            // Tracker error packet: action(4) tx(4) message
            if (n >= 8) {
                u32 act, tx;
                memcpy(&act, buffer, 4);
                memcpy(&tx, buffer + 4, 4);
                if (ntohl(act) == ACTION_ERROR && ntohl(tx) == tx_id) {
                    fprintf(stderr, "Tracker error: %.*s\n", (int)(n - 8), (char *)buffer + 8);
                    return -1;
                }
            }

            if (n >= (ssize_t)sizeof(AnnounceResponse)) {
                AnnounceResponse resp;
                memcpy(&resp, buffer, sizeof(resp));

                resp.action = ntohl(resp.action);
                resp.transaction_id = ntohl(resp.transaction_id);
                resp.interval = ntohl(resp.interval);
                resp.leechers = ntohl(resp.leechers);
                resp.seeders = ntohl(resp.seeders);

                if (resp.action == ACTION_ANNOUNCE && resp.transaction_id == tx_id) {
                    printf("\nTracker Stats:\n");
                    printf("  Seeders: %u\n", resp.seeders);
                    printf("  Leechers: %u\n", resp.leechers);
                    printf("  Interval: %u seconds\n", resp.interval);

                    size_t peer_data_size = n - sizeof(AnnounceResponse);

                    if (peer_data_size % sizeof(Peer) != 0) {
                        fprintf(stderr, "Malformed peer list\n");
                        return -1;
                    }

                    size_t num_peers = peer_data_size / sizeof(Peer);

                    if (num_peers > 0) {
                        Peer *peers = arena_alloc(arena, num_peers * sizeof(Peer));
                        if (!peers) return -1;
                        memcpy(peers, buffer + sizeof(AnnounceResponse), num_peers * sizeof(Peer));

                        *peers_out = peers;
                        *peer_count_out = num_peers;
                    }

                    printf("Announce successful!\n");
                    return 0;
                }
            }
        }

        printf("Announce attempt failed\n");
        timeout *= 2;
    }

    fprintf(stderr, "Announce failed after retries\n");
    return -1;
}

// total size is 68 bytes
typedef struct {
    u8 pstrlen;      // 19 length of string "BitTorrent protocol"
    u8 pstr[19];     // the string "BitTorrent protocol"
    u8 reserved[8];  // Feature flags, all zeros for now
    u8 info_hash[20];// SHA-1 hash of info dict
    u8 peer_id[20];  // our peer ID
} __attribute__((packed)) Handshake;

Handshake *build_handshake(Arena *arena, const u8 info_hash[20], const u8 peer_id[20]) {
    Handshake *hs = arena_alloc(arena, sizeof(Handshake));
    if (!hs) return NULL;

    hs->pstrlen = 19;
    memcpy(hs->pstr, "BitTorrent protocol", 19);
    memset(hs->reserved, 0, 8);
    memcpy(hs->info_hash, info_hash, 20);
    memcpy(hs->peer_id, peer_id, 20);

    return hs;
}

// Message types
typedef enum {
    MSG_KEEP_ALIVE = 20,   // internal sentinel: a length-0 message has no type byte on the wire
    MSG_CHOKE = 0,
    MSG_UNCHOKE = 1,
    MSG_INTERESTED = 2,
    MSG_NOT_INTERESTED = 3,
    MSG_HAVE = 4,
    MSG_BITFIELD = 5,
    MSG_REQUEST = 6,
    MSG_PIECE = 7,
    MSG_CANCEL = 8,
    MSG_PORT = 9
} MessageType;

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

// Read exactly n bytes.
//   0  = success
//  -1  = connection closed / error / timeout in the middle of the data
//  -2  = clean timeout with nothing received yet (nothing consumed from the stream)
static int recv_all(socket_t s, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(s, (char *)buf + got, n - got, 0);
        if (r > 0) { got += (size_t)r; continue; }
        if (r == 0) return -1;                                   // peer closed
        if (errno == EINTR) continue;
        if ((errno == EAGAIN || errno == EWOULDBLOCK) && got == 0) return -2;
        return -1;
    }
    return 0;
}

// Write exactly n bytes. MSG_NOSIGNAL: a dead peer gives EPIPE instead of killing us with SIGPIPE.
static int send_all(socket_t s, const void *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = send(s, (const char *)buf + sent, n - sent, MSG_NOSIGNAL);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        sent += (size_t)r;
    }
    return 0;
}

// The ONLY place a peer socket is closed. Safe to call more than once.
static void peer_close(PeerConnection *peer) {
    if (peer && peer->sock != INVALID_SOCKET_VALUE) {
        close_socket(peer->sock);
        peer->sock = INVALID_SOCKET_VALUE;
    }
}

// Does the peer have this piece? Bitfield bits are big-endian within each byte:
// piece 0 is the MSB of byte 0.
int peer_has_piece(PeerConnection *peer, u32 piece_index) {
    if (!peer->bitfield) return 0;

    u32 byte_idx = piece_index / 8;
    u32 bit_idx = 7 - (piece_index % 8);

    if (byte_idx >= peer->bitfield_len) return 0;

    return (peer->bitfield[byte_idx] >> bit_idx) & 1;
}

// Record a HAVE message
static void peer_set_piece(PeerConnection *peer, u32 piece_index) {
    u32 byte_idx = piece_index / 8;
    if (peer->bitfield && byte_idx < peer->bitfield_len)
        peer->bitfield[byte_idx] |= (u8)(1u << (7 - (piece_index % 8)));
}

// Print bitfield for debugging
void print_bitfield(PeerConnection *peer, u32 total_pieces) {
    printf("Bitfield visualization (first 80 pieces):\n");
    for (u32 i = 0; i < total_pieces && i < 80; i++) {
        printf("%c", peer_has_piece(peer, i) ? '#' : '.');
        if ((i + 1) % 40 == 0) printf("\n");
    }
    printf("\n");
}

// Receive one message: [4 bytes: length][1 byte: type][N bytes: payload]
// Returns 0 ok, -1 fatal (drop the peer), -2 timeout with nothing read (safe to retry).
int peer_recv_message(PeerConnection *peer, u8 *type_out, u8 *payload,
                      u32 *payload_len_out, u32 max_payload) {
    u8 len_bytes[4];
    int rc = recv_all(peer->sock, len_bytes, 4);
    if (rc == -2) return -2;
    if (rc != 0) return -1;

    u32 net_len;
    memcpy(&net_len, len_bytes, 4);          // memcpy: no unaligned/aliasing UB
    u32 msg_len = ntohl(net_len);

    // length 0 = keep-alive: no type byte, no payload
    if (msg_len == 0) {
        *payload_len_out = 0;
        *type_out = MSG_KEEP_ALIVE;
        peer->last_message_time = time(NULL);
        return 0;
    }

    // too big for the caller's buffer: the stream is now desynced, so drop the peer
    if (msg_len - 1 > max_payload) {
        fprintf(stderr, "Message too large: %u bytes\n", msg_len);
        return -1;
    }

    u8 type;
    if (recv_all(peer->sock, &type, 1) != 0) return -1;   // timeout mid-message is fatal
    *type_out = type;

    *payload_len_out = msg_len - 1;
    if (msg_len > 1 && recv_all(peer->sock, payload, msg_len - 1) != 0) return -1;

    peer->last_message_time = time(NULL);
    return 0;
}

// Count how many of the torrent's pieces the peer has
u32 peer_count_pieces(PeerConnection *peer, u32 total_pieces) {
    if (!peer->bitfield) return 0;

    u32 count = 0;
    for (u32 i = 0; i < total_pieces; i++) {
        if (peer_has_piece(peer, i)) count++;
    }
    return count;
}

// Read the peer's initial bitfield. Peers with no pieces may legitimately send nothing,
// so a quiet peer is not an error: it just ends up advertising zero pieces.
int peer_receive_bitfield(PeerConnection *peer, u32 expected_pieces, Arena *arena) {
    usize len = ((usize)expected_pieces + 7) / 8;

    peer->bitfield = arena_alloc(arena, len);
    u8 *payload = arena_alloc(arena, len + 16);
    if (!peer->bitfield || !payload) return -1;
    memset(peer->bitfield, 0, len);
    peer->bitfield_len = len;      // so HAVE messages can always be recorded

    for (int tries = 0; tries < 5; tries++) {          // skip a few keep-alives
        u8 type;
        u32 plen;
        int rc = peer_recv_message(peer, &type, payload, &plen, (u32)(len + 16));
        if (rc == -2) return 0;      // peer sent nothing: no pieces advertised (yet)
        if (rc < 0) return -1;       // connection is dead

        if (type == MSG_KEEP_ALIVE) continue;

        if (type == MSG_BITFIELD) {
            memcpy(peer->bitfield, payload, plen < len ? plen : len);
            printf("  Peer %s:%u has %u/%u pieces\n", peer->ip, peer->port,
                   peer_count_pieces(peer, expected_pieces), expected_pieces);
        } else if (type == MSG_HAVE && plen == 4) {
            u32 n;
            memcpy(&n, payload, 4);
            peer_set_piece(peer, ntohl(n));
        } else if (type == MSG_UNCHOKE) {
            peer->peer_choking = 0;
        }
        return 0;
    }
    return 0;
}

// Connect to a peer and perform the handshake + initial bitfield exchange
int peer_connect(PeerConnection *peer, const u8 info_hash[20], const u8 peer_id[20],
                 Arena *arena, u32 num_pieces) {
    printf("Connecting to peer %s:%u\n", peer->ip, peer->port);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer->port);

    if (inet_pton(AF_INET, peer->ip, &addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid IP address: %s\n", peer->ip);
        return -1;
    }

    peer->sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (peer->sock == INVALID_SOCKET_VALUE) {
        perror("socket");
        return -1;
    }

    // Non-blocking connect so we can bound it with select()
    int flags = fcntl(peer->sock, F_GETFL, 0);
    if (flags == -1 || fcntl(peer->sock, F_SETFL, flags | O_NONBLOCK) == -1) {
        perror("fcntl");
        peer_close(peer);
        return -1;
    }

    int ret = connect(peer->sock, (struct sockaddr *)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) {
        perror("connect");
        peer_close(peer);
        return -1;
    }

    if (ret < 0) {  // in progress
        fd_set writefds;
        struct timeval tv;
        tv.tv_sec = PEER_CONNECT_TIMEOUT;
        tv.tv_usec = 0;

        FD_ZERO(&writefds);
        FD_SET(peer->sock, &writefds);

        ret = select(peer->sock + 1, NULL, &writefds, NULL, &tv);
        if (ret < 0) {
            perror("select");
            peer_close(peer);
            return -1;
        } else if (ret == 0) {
            fprintf(stderr, "Connection timeout (%s:%u)\n", peer->ip, peer->port);
            peer_close(peer);
            return -1;
        }

        int connect_error = 0;
        socklen_t len = sizeof(connect_error);
        if (getsockopt(peer->sock, SOL_SOCKET, SO_ERROR, &connect_error, &len) < 0) {
            perror("getsockopt");
            peer_close(peer);
            return -1;
        }
        if (connect_error != 0) {
            fprintf(stderr, "Connection failed (%s:%u): %s\n", peer->ip, peer->port,
                    strerror(connect_error));
            peer_close(peer);
            return -1;
        }
    }

    // Back to blocking mode, with I/O timeouts
    flags = fcntl(peer->sock, F_GETFL, 0);
    fcntl(peer->sock, F_SETFL, flags & ~O_NONBLOCK);

    struct timeval tv;
    tv.tv_sec = PEER_IO_TIMEOUT;
    tv.tv_usec = 0;
    if (setsockopt(peer->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        perror("setsockopt SO_RCVTIMEO");
    if (setsockopt(peer->sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)
        perror("setsockopt SO_SNDTIMEO");

    printf("Connected to peer %s:%u, sending handshake...\n", peer->ip, peer->port);

    Handshake *hs = build_handshake(arena, info_hash, peer_id);
    Handshake *hs_recv = arena_alloc(arena, sizeof(Handshake));
    if (!hs || !hs_recv) {
        peer_close(peer);
        return -1;
    }

    if (send_all(peer->sock, hs, sizeof(Handshake)) != 0) {
        fprintf(stderr, "Failed to send handshake\n");
        peer_close(peer);
        return -1;
    }

    memset(hs_recv, 0, sizeof(Handshake));
    if (recv_all(peer->sock, hs_recv, sizeof(Handshake)) != 0) {
        fprintf(stderr, "Failed to receive handshake\n");
        peer_close(peer);
        return -1;
    }

    if (hs_recv->pstrlen != 19 || memcmp(hs_recv->pstr, "BitTorrent protocol", 19) != 0) {
        fprintf(stderr, "Bad handshake protocol string\n");
        peer_close(peer);
        return -1;
    }

    if (memcmp(hs_recv->info_hash, info_hash, 20) != 0) {
        fprintf(stderr, "Info hash mismatch!\n");
        peer_close(peer);
        return -1;
    }

    printf("Handshake successful with %s:%u\n", peer->ip, peer->port);

    // The peer may now send a bitfield: one bit per piece saying what it has.
    if (peer_receive_bitfield(peer, num_pieces, arena) < 0) {
        peer_close(peer);
        return -1;
    }

    peer->last_message_time = time(NULL);
    return 0;
}

// Send a message to peer
int peer_send_message(PeerConnection *peer, u8 type, const u8 *payload, u32 payload_len) {
    // [length (4 bytes)][type (1 byte)][payload]
    u8 buffer[payload_len + 5];
    u32 message_len = htonl(payload_len + 1);  // +1 for type byte

    memcpy(buffer, &message_len, 4);
    buffer[4] = type;
    if (payload_len > 0) {
        memcpy(buffer + 5, payload, payload_len);
    }

    if (send_all(peer->sock, buffer, sizeof(buffer)) != 0) {
        perror("send");
        return -1;
    }

    peer->last_message_time = time(NULL);
    return 0;
}

typedef struct {
    u32 index;
    u32 begin;
    u32 length;
} __attribute__((packed)) RequestMessage;

typedef struct {
    u32 index;
    u32 begin;
} __attribute__((packed)) PieceMessage;

int peer_request_block(PeerConnection *peer, u32 piece_index, u32 block_offset, u32 block_size) {
    RequestMessage req = {
        .index = htonl(piece_index),
        .begin = htonl(block_offset),
        .length = htonl(block_size)
    };

    return peer_send_message(peer, MSG_REQUEST, (u8 *)&req, sizeof(req));
}

int peer_download_piece(PeerConnection *peer, u32 piece_index, u32 piece_size, u8 *piece_data) {
    printf("\nDownloading piece %u from %s:%u\n", piece_index, peer->ip, peer->port);

    // Only negotiate if we're currently choked (first piece, or choked again since)
    if (peer->peer_choking) {
        if (!peer->am_interested) {
            if (peer_send_message(peer, MSG_INTERESTED, NULL, 0) < 0) {
                fprintf(stderr, "Failed to send interested\n");
                return -1;
            }
            peer->am_interested = 1;
        }

        // FIX: bounded by a wall-clock deadline. Previously a recv timeout never
        // incremented the counter, so a peer that never unchoked hung the thread forever.
        printf("Waiting for peer to unchoke...\n");
        time_t deadline = time(NULL) + UNCHOKE_TIMEOUT;

        while (peer->peer_choking) {
            if (time(NULL) >= deadline) {
                fprintf(stderr, "Timeout waiting for unchoke\n");
                return -1;
            }

            u8 msg_type;
            u8 payload[1024];
            u32 payload_len;

            int rc = peer_recv_message(peer, &msg_type, payload, &payload_len, sizeof(payload));
            if (rc == -2) continue;     // recv timeout; the deadline bounds the loop
            if (rc < 0) return -1;      // real error: give up on this peer

            switch (msg_type) {
                case MSG_UNCHOKE:
                    printf("Peer unchoked!\n");
                    peer->peer_choking = 0;
                    break;
                case MSG_CHOKE:
                    peer->peer_choking = 1;
                    break;
                case MSG_HAVE:
                    if (payload_len == 4) {
                        u32 n;
                        memcpy(&n, payload, 4);
                        peer_set_piece(peer, ntohl(n));
                    }
                    break;
                default:
                    break;
            }
        }
    }

    // Download the piece in blocks
    u32 downloaded = 0;
    while (downloaded < piece_size) {
        u32 block_size = (piece_size - downloaded < BLOCK_SIZE) ? (piece_size - downloaded) : BLOCK_SIZE;

        if (peer_request_block(peer, piece_index, downloaded, block_size) < 0) {
            fprintf(stderr, "Failed to request block\n");
            return -1;
        }

        u8 msg_type;
        u8 payload[BLOCK_SIZE + 8];
        u32 payload_len;

        int got_block = 0;
        int retries = 0;
        while (!got_block && retries < 3) {
            int rc = peer_recv_message(peer, &msg_type, payload, &payload_len, sizeof(payload));
            if (rc == -2) { retries++; continue; }     // timeout, nothing consumed
            if (rc < 0) return -1;                     // dead connection: don't spin on it

            if (msg_type == MSG_PIECE) {
                if (payload_len < 8) {
                    fprintf(stderr, "Invalid piece message\n");
                    retries++;
                    continue;
                }

                PieceMessage *pm = (PieceMessage *)payload;
                u32 recv_index = ntohl(pm->index);
                u32 recv_begin = ntohl(pm->begin);
                u32 data_len = payload_len - 8;

                // FIX: data_len must equal what we asked for, otherwise a peer can make us
                // memcpy past the end of piece_data.
                if (recv_index != piece_index || recv_begin != downloaded || data_len != block_size) {
                    printf("Unexpected piece data (expected index %u offset %u len %u, got %u offset %u len %u)\n",
                           piece_index, downloaded, block_size, recv_index, recv_begin, data_len);
                    retries++;
                    continue;
                }

                memcpy(piece_data + downloaded, payload + 8, data_len);
                downloaded += data_len;
                got_block = 1;

            } else if (msg_type == MSG_KEEP_ALIVE) {
                continue;
            } else if (msg_type == MSG_CHOKE) {
                fprintf(stderr, "Peer choked us\n");
                peer->peer_choking = 1;
                return -1;
            } else if (msg_type == MSG_HAVE) {
                if (payload_len == 4) {
                    u32 n;
                    memcpy(&n, payload, 4);
                    peer_set_piece(peer, ntohl(n));
                }
                continue;      // not counted as a retry
            } else {
                retries++;
            }
        }

        if (!got_block) {
            fprintf(stderr, "Failed to receive block\n");
            return -1;
        }
    }

    printf("Piece %u downloaded (%u bytes)\n", piece_index, piece_size);
    return 0;
}

int verify_piece(u8 *piece_data, usize piece_length, piece_hash expected_hash) {
    u8 computed_hash[20];
    sha1_digest(piece_data, piece_length, computed_hash);

    if (memcmp(computed_hash, expected_hash.data, 20) == 0) {
        printf("Piece verified OK\n");
        return 0;
    }

    printf("Piece verification FAILED!\n  Expected: ");
    print_single_hash(expected_hash.data);
    printf("  Computed: ");
    print_single_hash(computed_hash);
    return -1;
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

// A single path component from a torrent must be a plain name: no "..", no "/",
// no embedded NUL. Otherwise a malicious torrent can write outside the output dir.
static int safe_component(const char *s, size_t len) {
    if (len == 0) return 0;
    if (strlen(s) != len) return 0;                      // embedded NUL
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return 0;
    if (memchr(s, '/', len)) return 0;
    return 1;
}

// mkdir -p
static int mkdir_p(const char *path) {
    char tmp[1024];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) return -1;

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

typedef struct {
    DownloadState *state;
    Peer *peers;
    usize peer_count;
    u8 info_hash[20];
    u8 peer_id[20];
    Arena *arena;          // pointer, not value
} DownloadWorkerArgs;

PeerConnection *peer_create(const char *ip, u16 port, Arena *arena) {
    PeerConnection *peer = arena_alloc(arena, sizeof(PeerConnection));
    if (!peer) return NULL;

    memset(peer, 0, sizeof(PeerConnection));

    snprintf(peer->ip, sizeof(peer->ip), "%s", ip);
    peer->sock = INVALID_SOCKET_VALUE;    // FIX: memset left it at 0 == stdin
    peer->port = port;
    peer->am_choking = 1;
    peer->am_interested = 0;
    peer->peer_choking = 1;
    peer->peer_interested = 0;
    peer->last_message_time = time(NULL);

    return peer;
}

// ---------------------------------------------------------------------------
// Piece bookkeeping (all under state->lock)
// ---------------------------------------------------------------------------

static int all_verified_locked(DownloadState *st) {
    for (usize i = 0; i < st->num_pieces; i++)
        if (st->pieces[i].state != PIECE_VERIFIED) return 0;
    return 1;
}

// Claim a MISSING piece that THIS peer has.
// Returns the piece index, or -1 when this peer has nothing more to give us.
// If pieces are in flight elsewhere they might fail back to MISSING, so we wait for
// them instead of exiting early.
static int claim_piece(DownloadState *st, PeerConnection *peer) {
    pthread_mutex_lock(&st->lock);
    for (;;) {
        if (atomic_load(&st->stop_flag)) break;

        int in_flight = 0, complete = 1;
        for (usize i = 0; i < st->num_pieces; i++) {
            PieceState s = st->pieces[i].state;
            if (s != PIECE_VERIFIED) complete = 0;
            if (s == PIECE_MISSING && peer_has_piece(peer, (u32)i)) {
                st->pieces[i].state = PIECE_DOWNLOADING;
                pthread_mutex_unlock(&st->lock);
                return (int)i;
            }
            if (s == PIECE_DOWNLOADING) in_flight = 1;
        }

        if (complete || !in_flight) break;
        pthread_cond_wait(&st->piece_done, &st->lock);
    }
    pthread_mutex_unlock(&st->lock);
    return -1;
}

// Put a claimed piece back so another worker/peer can try it
static void release_piece(DownloadState *st, u32 piece_index) {
    pthread_mutex_lock(&st->lock);
    st->pieces[piece_index].state = PIECE_MISSING;
    pthread_cond_broadcast(&st->piece_done);
    pthread_mutex_unlock(&st->lock);
}

void mark_piece_done(DownloadState *state, u32 piece_index) {
    pthread_mutex_lock(&state->lock);
    state->pieces[piece_index].state = PIECE_VERIFIED;
    pthread_cond_broadcast(&state->piece_done);    // broadcast: several threads may be waiting
    pthread_mutex_unlock(&state->lock);
}

// Print download progress
void print_progress(DownloadState *state) {
    pthread_mutex_lock(&state->lock);

    size_t downloaded = 0, verified = 0;
    for (size_t i = 0; i < state->num_pieces; i++) {
        if (state->pieces[i].state >= PIECE_DOWNLOADED) downloaded++;
        if (state->pieces[i].state == PIECE_VERIFIED)   verified++;
    }

    double percent = (double)verified / state->num_pieces * 100.0;

    fprintf(stderr, "\033[2K\r[%3.0f%%] %zu/%zu pieces verified, %zu in progress\n",
            percent, verified, state->num_pieces, downloaded - verified);
    fflush(stderr);

    pthread_mutex_unlock(&state->lock);
}

// ---------------------------------------------------------------------------
// Disk I/O: read or write the byte range of one piece, across file boundaries
// ---------------------------------------------------------------------------

static int io_all(int fd, u8 *buf, size_t n, off_t off, int is_write) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = is_write ? pwrite(fd, buf + done, n - done, off + (off_t)done)
                             : pread(fd, buf + done, n - done, off + (off_t)done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int piece_io(DownloadState *st, u32 piece_index, u8 *buf, usize piece_size, int is_write) {
    u64 piece_start = (u64)piece_index * st->piece_length;
    u64 piece_end = piece_start + piece_size;

    if (!st->is_multi_file) {
        if (io_all(st->output_fd, buf, piece_size, (off_t)piece_start, is_write) != 0) {
            perror(is_write ? "pwrite single-file" : "pread single-file");
            return -1;
        }
        return 0;
    }

    for (usize i = 0; i < st->file_map.count; i++) {
        FileEntry *fe = &st->file_map.files[i];
        u64 file_end = fe->offset + fe->length;

        if (file_end <= piece_start) continue;   // file entirely before this piece
        if (fe->offset >= piece_end) break;      // file entirely after this piece

        u64 overlap_start = piece_start > fe->offset ? piece_start : fe->offset;
        u64 overlap_end = piece_end < file_end ? piece_end : file_end;
        if (overlap_end <= overlap_start) continue;

        u64 buf_offset = overlap_start - piece_start;
        u64 file_offset = overlap_start - fe->offset;
        u64 len = overlap_end - overlap_start;

        if (io_all(fe->fd, buf + buf_offset, len, (off_t)file_offset, is_write) != 0) {
            fprintf(stderr, "%s failed: file=%s file_off=%llu len=%llu err=%s\n",
                    is_write ? "pwrite" : "pread", fe->path,
                    (unsigned long long)file_offset, (unsigned long long)len, strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int write_piece(DownloadState *state, u32 piece_index, u8 *buf, usize piece_size) {
    return piece_io(state, piece_index, buf, piece_size, 1);
}

// ---------------------------------------------------------------------------
// Worker: takes peers from a shared counter, keeps ONE connection per peer, and
// pulls every piece that peer has before moving on.
// ---------------------------------------------------------------------------
void *download_worker(void *arg) {
    DownloadWorkerArgs *a = (DownloadWorkerArgs *)arg;
    DownloadState *st = a->state;

    u8 *buf = malloc(st->piece_length);

    while (buf && !atomic_load(&st->stop_flag)) {
        usize pi = atomic_fetch_add(&st->next_peer, 1);
        if (pi >= a->peer_count) break;                 // no peers left to try

        // Everything allocated for this peer is scratch: reset when we're done with it.
        size_t arena_save = a->arena->offset;

        char ip[16];
        peer_ip_to_str(&a->peers[pi], ip);
        PeerConnection *peer = peer_create(ip, ntohs(a->peers[pi].port), a->arena);

        if (peer && peer_connect(peer, a->info_hash, a->peer_id, a->arena,
                                 (u32)st->num_pieces) == 0) {
            int idx;
            while ((idx = claim_piece(st, peer)) >= 0) {
                usize size = st->pieces[idx].size;

                if (peer_download_piece(peer, (u32)idx, (u32)size, buf) == 0 &&
                    verify_piece(buf, size, st->piece_hashes[idx]) == 0 &&
                    write_piece(st, (u32)idx, buf, size) == 0) {
                    mark_piece_done(st, (u32)idx);
                } else {
                    release_piece(st, (u32)idx);        // someone else can retry it
                    break;                              // this peer is bad: move to the next
                }
            }
        }

        if (peer) peer_close(peer);                     // the single close of this socket
        a->arena->offset = arena_save;
    }

    free(buf);

    pthread_mutex_lock(&st->lock);
    atomic_fetch_sub(&st->active_downloads, 1);
    pthread_cond_broadcast(&st->piece_done);
    pthread_mutex_unlock(&st->lock);
    return NULL;
}

int download_all_pieces(DownloadState *state, Peer *peers, usize peer_count,
                        const u8 info_hash[20], const u8 peer_id[20]) {
    if (!state || state->num_pieces == 0 || peer_count == 0) return -1;

    // Real runtime checks (an assert() would vanish under -DNDEBUG)
    if (state->is_multi_file) {
        for (usize i = 0; i < state->file_map.count; i++) {
            if (state->file_map.files[i].fd < 0) {
                fprintf(stderr, "file %zu is not open\n", i);
                return -1;
            }
        }
    } else if (state->output_fd < 0) {
        fprintf(stderr, "output file is not open\n");
        return -1;
    }

    printf("Starting download of %zu pieces with %zu peers\n", state->num_pieces, peer_count);

    u32 num_threads = peer_count < NUM_WORKERS ? (u32)peer_count : NUM_WORKERS;
    printf("Starting %u download threads\n", num_threads);

    pthread_t threads[NUM_WORKERS];
    int started[NUM_WORKERS] = {0};
    DownloadWorkerArgs args[NUM_WORKERS];

    atomic_init(&state->next_peer, 0);
    atomic_init(&state->active_downloads, (int)num_threads);

    for (u32 i = 0; i < num_threads; i++) {
        args[i].state = state;
        args[i].peers = peers;
        args[i].peer_count = peer_count;
        memcpy(args[i].info_hash, info_hash, 20);
        memcpy(args[i].peer_id, peer_id, 20);

        // each thread gets its own private arena
        args[i].arena = malloc(sizeof(Arena));
        *args[i].arena = arena_create(MB(8));

        if (pthread_create(&threads[i], NULL, download_worker, &args[i]) == 0) {
            started[i] = 1;
        } else {
            perror("pthread_create");
            atomic_fetch_sub(&state->active_downloads, 1);
        }
    }

    // Sleep on the condition variable instead of spinning. Wake up when a piece
    // completes, a worker exits, or once a second to refresh the progress line.
    for (;;) {
        pthread_mutex_lock(&state->lock);

        int done = all_verified_locked(state);
        int active = atomic_load(&state->active_downloads);

        if (!done && active > 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 1;
            pthread_cond_timedwait(&state->piece_done, &state->lock, &ts);
        }

        done = all_verified_locked(state);
        active = atomic_load(&state->active_downloads);
        pthread_mutex_unlock(&state->lock);

        print_progress(state);

        // all verified, or every worker ran out of peers
        if (done || active == 0) break;
    }

    atomic_store(&state->stop_flag, 1);
    pthread_mutex_lock(&state->lock);
    pthread_cond_broadcast(&state->piece_done);
    pthread_mutex_unlock(&state->lock);

    for (u32 i = 0; i < num_threads; i++) {
        if (started[i]) pthread_join(threads[i], NULL);
        arena_destroy(args[i].arena);
        free(args[i].arena);
    }

    pthread_mutex_lock(&state->lock);
    int ok = all_verified_locked(state);
    pthread_mutex_unlock(&state->lock);

    if (ok) printf("\nAll pieces downloaded and verified!\n");
    else    fprintf(stderr, "\nDownload incomplete: ran out of usable peers\n");

    return ok ? 0 : -1;
}

// Multi-file torrents: build the file map and open every file up front
static int build_file_map(DownloadState *state, BcodeNode *info, const char *output_dir, Arena *arena) {
    BcodeNode *name_node = dict_get(info, "name");
    const char *root_name = (name_node && name_node->type == BCODE_STRING)
                            ? (char *)name_node->string_val.data : "download";
    if (!safe_component(root_name, strlen(root_name))) {
        fprintf(stderr, "Unsafe torrent name\n");
        return -1;
    }

    BcodeNode *files = dict_get(info, "files");
    if (!files || files->type != BCODE_LIST || files->list_val.count == 0) {
        fprintf(stderr, "Empty or invalid 'files' list\n");
        return -1;
    }
    usize count = files->list_val.count;

    state->file_map.files = arena_alloc(arena, sizeof(FileEntry) * count);
    if (!state->file_map.files) return -1;
    state->file_map.count = count;
    for (usize i = 0; i < count; i++) state->file_map.files[i].fd = -1;

    u64 global_offset = 0;

    for (usize i = 0; i < count; i++) {
        BcodeNode *file_entry = files->list_val.items[i];
        FileEntry *fe = &state->file_map.files[i];

        BcodeNode *len_node = dict_get(file_entry, "length");
        if (!len_node || len_node->type != BCODE_INT || len_node->int_val < 0) {
            fprintf(stderr, "File %zu has an invalid length\n", i);
            return -1;
        }
        fe->length = (u64)len_node->int_val;
        fe->offset = global_offset;
        global_offset += fe->length;

        // ["MD5", "QuickSFV.EXE"] -> "MD5/QuickSFV.EXE"
        char rel_path[1024];
        size_t rl = 0;
        rel_path[0] = '\0';

        BcodeNode *path_list = dict_get(file_entry, "path");
        if (!path_list || path_list->type != BCODE_LIST || path_list->list_val.count == 0) {
            fprintf(stderr, "File %zu has no path\n", i);
            return -1;
        }
        for (usize j = 0; j < path_list->list_val.count; j++) {
            BcodeNode *seg = path_list->list_val.items[j];
            if (seg->type != BCODE_STRING ||
                !safe_component((char *)seg->string_val.data, seg->string_val.len)) {
                fprintf(stderr, "Unsafe path component in torrent (file %zu)\n", i);
                return -1;
            }
            int w = snprintf(rel_path + rl, sizeof(rel_path) - rl, "%s%s",
                             j > 0 ? "/" : "", seg->string_val.data);
            if (w < 0 || (size_t)w >= sizeof(rel_path) - rl) {
                fprintf(stderr, "Path too long (file %zu)\n", i);
                return -1;
            }
            rl += (size_t)w;
        }

        if (snprintf(fe->path, sizeof(fe->path), "%s/%s/%s", output_dir, root_name, rel_path)
                >= (int)sizeof(fe->path)) {
            fprintf(stderr, "Output path too long (file %zu)\n", i);
            return -1;
        }

        // Create parent directories
        char dir_path[1024];
        snprintf(dir_path, sizeof(dir_path), "%s", fe->path);
        char *last_slash = strrchr(dir_path, '/');
        if (last_slash) {
            *last_slash = '\0';
            if (mkdir_p(dir_path) < 0) {
                perror("mkdir");
                fprintf(stderr, "  path: %s\n", dir_path);
                return -1;
            }
        }

        if (access(fe->path, F_OK) == 0) state->had_existing_data = true;

        // O_RDWR (not O_WRONLY): we also pread() existing data to resume.
        // No O_TRUNC: keep anything that is already downloaded.
        fe->fd = open(fe->path, O_RDWR | O_CREAT, 0644);
        if (fe->fd < 0) {
            perror("open file entry");
            fprintf(stderr, "  path: %s\n", fe->path);
            return -1;
        }

        // Pre-allocate file size so pwrite at any offset works
        if (ftruncate(fe->fd, (off_t)fe->length) < 0) {
            perror("ftruncate file entry");
        }

        printf("File[%zu]: offset=%-14llu len=%-14llu path=%s\n",
               i, (unsigned long long)fe->offset,
               (unsigned long long)fe->length, fe->path);
    }

    state->total_size = global_offset;
    return 0;
}

DownloadState *download_state_create(u32 num_pieces, u32 piece_length, piece_hash *piece_hashes,
                                     BcodeNode *info, const char *output_dir, Arena *arena) {
    if (num_pieces == 0 || piece_length == 0 || !piece_hashes) {
        fprintf(stderr, "Invalid torrent geometry\n");
        return NULL;
    }

    DownloadState *state = calloc(1, sizeof(DownloadState));
    if (!state) return NULL;

    state->pieces = arena_alloc(arena, sizeof(Piece) * num_pieces);
    if (!state->pieces) { free(state); return NULL; }

    state->num_pieces = num_pieces;
    state->piece_hashes = piece_hashes;
    state->piece_length = piece_length;
    state->output_fd = -1;       // multi-file torrents must not look like fd 0

    if (mkdir_p(output_dir) < 0) {
        perror("mkdir output dir");
        free(state);
        return NULL;
    }

    // Step 1: single or multi file?
    state->files_list = dict_get(info, "files");
    state->is_multi_file = (state->files_list && state->files_list->type == BCODE_LIST);

    BcodeNode *name = dict_get(info, "name");
    const char *torrent_name = (name && name->type == BCODE_STRING)
        ? (char *)name->string_val.data : "output.bin";
    if (!safe_component(torrent_name, strlen(torrent_name))) {
        fprintf(stderr, "Unsafe torrent name\n");
        free(state);
        return NULL;
    }

    // Step 2: open output file(s)
    if (state->is_multi_file) {
        if (snprintf(state->output_path, sizeof(state->output_path), "%s/%s",
                     output_dir, torrent_name) >= (int)sizeof(state->output_path)) {
            free(state);
            return NULL;
        }
        if (build_file_map(state, info, output_dir, arena) < 0) {
            free(state);
            return NULL;
        }
        // total_size was set by build_file_map
    } else {
        if (snprintf(state->output_path, sizeof(state->output_path), "%s/%s",
                     output_dir, torrent_name) >= (int)sizeof(state->output_path)) {
            free(state);
            return NULL;
        }

        BcodeNode *len_node = dict_get(info, "length");
        if (!len_node || len_node->type != BCODE_INT || len_node->int_val <= 0) {
            fprintf(stderr, "Single-file torrent has no valid length\n");
            free(state);
            return NULL;
        }
        state->total_size = (u64)len_node->int_val;

        if (access(state->output_path, F_OK) == 0) state->had_existing_data = true;

        // O_RDWR, no O_TRUNC: lets a restart pick up where it left off
        state->output_fd = open(state->output_path, O_RDWR | O_CREAT, 0644);
        if (state->output_fd < 0) {
            perror("open");
            free(state);
            return NULL;
        }
        if (ftruncate(state->output_fd, (off_t)state->total_size) < 0) {
            perror("ftruncate");
            close(state->output_fd);
            free(state);
            return NULL;
        }
    }

    // The piece count and piece length must actually describe total_size
    u64 pl = piece_length;
    if (state->total_size > (u64)num_pieces * pl ||
        state->total_size <= (u64)(num_pieces - 1) * pl) {
        fprintf(stderr, "Torrent size (%llu) doesn't match %u pieces of %u bytes\n",
                (unsigned long long)state->total_size, num_pieces, piece_length);
        free(state);
        return NULL;
    }

    // Piece array (needs total_size)
    for (usize i = 0; i < num_pieces; i++) {
        state->pieces[i].index = (u32)i;
        state->pieces[i].state = PIECE_MISSING;
        state->pieces[i].size = piece_length;
    }

    // The last piece is usually smaller
    u64 last = state->total_size - (u64)(num_pieces - 1) * pl;
    state->pieces[num_pieces - 1].size = (usize)last;
    printf("Last piece size: %llu bytes (piece_length=%u)\n", (unsigned long long)last, piece_length);

    pthread_mutex_init(&state->lock, NULL);
    pthread_cond_init(&state->piece_done, NULL);
    atomic_init(&state->stop_flag, 0);
    atomic_init(&state->active_downloads, 0);
    atomic_init(&state->next_peer, 0);

    // Resume: if there was already data on disk, hash it and skip pieces that are good
    if (state->had_existing_data) {
        u8 *buf = malloc(piece_length);
        usize have = 0;
        for (usize i = 0; buf && i < num_pieces; i++) {
            u8 h[20];
            if (piece_io(state, (u32)i, buf, state->pieces[i].size, 0) != 0) continue;
            sha1_digest(buf, state->pieces[i].size, h);
            if (memcmp(h, piece_hashes[i].data, 20) == 0) {
                state->pieces[i].state = PIECE_VERIFIED;
                have++;
            }
        }
        free(buf);
        printf("Resume check: %zu/%u pieces already on disk\n", have, num_pieces);
    }

    return state;
}

void file_map_close(FileMap *fm) {
    for (usize i = 0; i < fm->count; i++) {
        if (fm->files[i].fd >= 0) {
            fsync(fm->files[i].fd);   // make sure data hits disk, not just the page cache
            close(fm->files[i].fd);
            fm->files[i].fd = -1;
        }
    }
}

// Main tracker communication function.
// Returns 0 only if the whole torrent was downloaded and verified.
int communicate_with_tracker(const char *tracker_url, const u8 info_hash[20], Arena *arena,
                             TorrentFile *torrent_file, BcodeNode *info_dict,
                             const char *output_dir) {
    TrackerURL url;
    if (parse_tracker_url(tracker_url, &url) < 0) {
        return -1;
    }

    printf("Connecting to tracker: %s:%d\n", url.host, url.port);

    // Resolve hostname (getaddrinfo is thread-safe and not deprecated)
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%d", url.port);

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(url.host, portstr, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "Failed to resolve hostname: %s\n", gai_strerror(gai));
        return -1;
    }

    struct sockaddr_in tracker_addr;
    memset(&tracker_addr, 0, sizeof(tracker_addr));
    memcpy(&tracker_addr, res->ai_addr, sizeof(tracker_addr));
    freeaddrinfo(res);

    socket_t sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET_VALUE) {
        perror("socket failed");
        return -1;
    }

    // One peer ID for this whole session: tracker and peers see the same one
    u8 peer_id[20];
    generate_peer_id(peer_id);

    // Step 1: Connect
    u64 connection_id;
    if (tracker_connect(sock, &tracker_addr, &connection_id) < 0) {
        close_socket(sock);
        return -1;
    }

    // Step 2: Announce
    Peer *peers = NULL;
    size_t peer_count = 0;

    if (tracker_announce(sock, &tracker_addr, connection_id, info_hash, peer_id,
                         (u64)torrent_file->length, &peers, &peer_count, arena) < 0) {
        close_socket(sock);
        return -1;
    }

    close_socket(sock);     // done with the tracker

    if (!peers || peer_count == 0) {
        fprintf(stderr, "Tracker returned no peers\n");
        return -1;
    }

    print_peers(peers, peer_count);

    DownloadState *dl_state = download_state_create(
        torrent_file->num_pieces,
        (u32)torrent_file->piece_length,
        torrent_file->pieceHashes,
        info_dict,
        output_dir,
        arena
    );

    if (!dl_state) {
        fprintf(stderr, "Failed to create download state\n");
        return -1;
    }

    printf("output_path = %s\n", dl_state->output_path);

    int rc = download_all_pieces(dl_state, peers, peer_count, info_hash, peer_id);

    // Flush and close all file descriptors
    if (dl_state->is_multi_file) {
        file_map_close(&dl_state->file_map);
    } else if (dl_state->output_fd >= 0) {
        fsync(dl_state->output_fd);
        close(dl_state->output_fd);
        dl_state->output_fd = -1;
    }

    pthread_mutex_destroy(&dl_state->lock);
    pthread_cond_destroy(&dl_state->piece_done);
    free(dl_state);

    return rc;
}

void get_filenames(BcodeNode *info_dict) {
    BcodeNode *files = dict_get(info_dict, "files");
    if (files && files->type == BCODE_LIST) {
        for (size_t i = 0; i < files->list_val.count; i++) {
            BcodeNode *file_path = dict_get(files->list_val.items[i], "path");
            if (file_path && file_path->type == BCODE_LIST) {
                for (size_t j = 0; j < file_path->list_val.count; j++) {
                    BcodeNode *real_path = file_path->list_val.items[j];
                    if (real_path && real_path->type == BCODE_STRING) {
                        printf("%s: ", real_path->string_val.data);
                    }
                }
            }

            BcodeNode *file_length = dict_get(files->list_val.items[i], "length");
            if (file_length && file_length->type == BCODE_INT) {
                printf("%lld\n", (long long)file_length->int_val);
            }
        }
    }
}

static int is_udp_url(const BcodeNode *n) {
    return n && n->type == BCODE_STRING && strncmp((char *)n->string_val.data, "udp://", 6) == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <file.torrent> [output_dir]\n", argv[0]);
        return 1;
    }

    const char *output_dir = argc >= 3 ? argv[2] : "/tmp";

    // A peer that hangs up must not kill the process with SIGPIPE
    signal(SIGPIPE, SIG_IGN);

    Arena arena = arena_create(MB(40));

    Buffer torrent = read_entire_file(argv[1], &arena);
    if (!torrent.data || torrent.len == 0) {
        fprintf(stderr, "Failed to load torrent\n");
        return 1;
    }

    // bencoded torrent files start with 'd'
    if (torrent.data[0] != 'd') {
        fprintf(stderr, "Invalid torrent file\n");
        return 1;
    }

    Parser parser = {
        .data = torrent.data,
        .pos = 0,
        .len = torrent.len,
        .arena = &arena,
        .depth = 0
    };

    BcodeNode *root = parse_value(&parser);
    if (!root) {
        fprintf(stderr, "Failed to parse torrent\n");
        return 1;
    }

    TorrentFile torrentFile = buildTorrentFile(&torrent, root, &arena);

    BcodeNode *info_dict = dict_get(root, "info");
    if (!info_dict || info_dict->type != BCODE_DICT || !torrentFile.pieceHashes ||
        torrentFile.piece_length == 0 || torrentFile.length == 0) {
        fprintf(stderr, "Torrent is missing required info fields\n");
        return 1;
    }

    BcodeNode *file_name = dict_get(info_dict, "name");
    if (file_name && file_name->type == BCODE_STRING) {
        printf("File Name: %s\n\n", file_name->string_val.data);
    }

    // Try the main tracker, then every UDP tracker in announce-list, until one
    // delivers the complete torrent. Progress carries over between attempts
    // because each attempt re-checks what is already on disk.
    int ok = -1;

    BcodeNode *announce = dict_get(root, "announce");
    if (is_udp_url(announce)) {
        printf("Tracker: %s\n\n", announce->string_val.data);
        ok = communicate_with_tracker((char *)announce->string_val.data, torrentFile.info_hash,
                                      &arena, &torrentFile, info_dict, output_dir);
    }

    BcodeNode *al = torrentFile.announce_list;
    for (size_t i = 0; ok != 0 && al && i < al->list_val.count; i++) {
        BcodeNode *tier = al->list_val.items[i];
        if (tier->type != BCODE_LIST) continue;
        for (size_t j = 0; ok != 0 && j < tier->list_val.count; j++) {
            BcodeNode *t = tier->list_val.items[j];
            if (!is_udp_url(t)) continue;
            printf("Tracker (announce-list): %s\n\n", t->string_val.data);
            ok = communicate_with_tracker((char *)t->string_val.data, torrentFile.info_hash,
                                          &arena, &torrentFile, info_dict, output_dir);
        }
    }

    if (ok != 0) fprintf(stderr, "Download did not complete (no usable UDP tracker/peers)\n");

    arena_destroy(&arena);
    return ok == 0 ? 0 : 1;
}
