#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include <time.h>

// ---------------- timing ----------------
typedef struct {
  uint64_t ns_io_read;          // freadの時間（目安）
  uint64_t ns_update_copy;      // sha1_update: bufferへのコピー
  uint64_t ns_update_transform; // sha1_update: transform呼び出し時間
  uint64_t ns_tf_w0_15;         // transform: W[0..15]
  uint64_t ns_tf_w16_79;        // transform: W[16..79]
  uint64_t ns_tf_rounds;        // transform: 80 rounds
  uint64_t ns_tf_feed;          // transform: feed-forward（足し戻し）
  uint64_t ns_final_pad;        // final: padding一式
  uint64_t count_blocks;        // transform呼び出し回数
} SHA1_STATS;

static SHA1_STATS g_stats;

static inline uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void print_stats(void) {
  uint64_t total =
    g_stats.ns_io_read +
    g_stats.ns_update_copy +
    g_stats.ns_update_transform +
    g_stats.ns_tf_w0_15 +
    g_stats.ns_tf_w16_79 +
    g_stats.ns_tf_rounds +
    g_stats.ns_tf_feed +
    g_stats.ns_final_pad;

  if (total == 0) total = 1;

  #define P(name, v) \
    printf("%-18s %12" PRIu64 " ms  (%6.2f%%)\n", name, (v)/1000000ull, (double)(v)*100.0/(double)total)

  printf("\n--- profiling (approx) ---\n");
  printf("blocks: %" PRIu64 "\n", g_stats.count_blocks);
  P("io_read",          g_stats.ns_io_read);
  P("update_copy",      g_stats.ns_update_copy);
  P("update_transform", g_stats.ns_update_transform);
  P("tf_w0_15",         g_stats.ns_tf_w0_15);
  P("tf_w16_79",        g_stats.ns_tf_w16_79);
  P("tf_rounds",        g_stats.ns_tf_rounds);
  P("tf_feed",          g_stats.ns_tf_feed);
  P("final_pad",        g_stats.ns_final_pad);
  P("TOTAL",            total);

  #undef P
}

// ---------------- SHA-1 ----------------
typedef struct {
  uint32_t h0, h1, h2, h3, h4;
  uint64_t total_bits;
  uint8_t  buffer[64];
  size_t   buffer_len;
} SHA1_CTX;

static inline uint32_t rotl32(uint32_t x, unsigned n) {
  return (x << n) | (x >> (32u - n));
}

static inline uint32_t read_u32_be(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) |
         ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] <<  8) |
         ((uint32_t)p[3] <<  0);
}

static inline void write_u32_be(uint8_t *out, uint32_t x) {
  out[0] = (uint8_t)(x >> 24);
  out[1] = (uint8_t)(x >> 16);
  out[2] = (uint8_t)(x >>  8);
  out[3] = (uint8_t)(x >>  0);
}

static inline void write_u64_be(uint8_t *out, uint64_t x) {
  out[0] = (uint8_t)(x >> 56);
  out[1] = (uint8_t)(x >> 48);
  out[2] = (uint8_t)(x >> 40);
  out[3] = (uint8_t)(x >> 32);
  out[4] = (uint8_t)(x >> 24);
  out[5] = (uint8_t)(x >> 16);
  out[6] = (uint8_t)(x >>  8);
  out[7] = (uint8_t)(x >>  0);
}

static inline void sha1_transform(SHA1_CTX *ctx, const uint8_t block[64]) {
  g_stats.count_blocks++;

  uint32_t W[80];

  // W[0..15]
  {
    uint64_t t0 = now_ns();
    for (int i = 0; i < 16; i++) {
      W[i] = read_u32_be(block + (i * 4));
    }
    g_stats.ns_tf_w0_15 += (now_ns() - t0);
  }

  // W[16..79]
  {
    uint64_t t0 = now_ns();
    for (int t = 16; t < 80; t++) {
      uint32_t x = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16];
      W[t] = rotl32(x, 1);
    }
    g_stats.ns_tf_w16_79 += (now_ns() - t0);
  }

  uint32_t a = ctx->h0;
  uint32_t b = ctx->h1;
  uint32_t c = ctx->h2;
  uint32_t d = ctx->h3;
  uint32_t e = ctx->h4;

  // 80 rounds
  {
    uint64_t t0 = now_ns();
    for (int t = 0; t < 80; t++) {
      uint32_t f, k;

      if (t < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999;
      } else if (t < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1;
      } else if (t < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDC;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6;
      }

      uint32_t temp = rotl32(a, 5) + f + e + W[t] + k;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }
    g_stats.ns_tf_rounds += (now_ns() - t0);
  }

  // feed-forward
  {
    uint64_t t0 = now_ns();
    ctx->h0 += a;
    ctx->h1 += b;
    ctx->h2 += c;
    ctx->h3 += d;
    ctx->h4 += e;
    g_stats.ns_tf_feed += (now_ns() - t0);
  }
}

static inline void sha1_init(SHA1_CTX *ctx) {
  ctx->h0 = 0x67452301;
  ctx->h1 = 0xEFCDAB89;
  ctx->h2 = 0x98BADCFE;
  ctx->h3 = 0x10325476;
  ctx->h4 = 0xC3D2E1F0;

  ctx->total_bits = 0;
  ctx->buffer_len = 0;
}

static inline void sha1_update(SHA1_CTX *ctx, const uint8_t *data, size_t len) {
  ctx->total_bits += (uint64_t)len * 8;

  while (len > 0) {
    size_t space = 64 - ctx->buffer_len;
    size_t take  = (len < space) ? len : space;

    // copy cost
    {
      uint64_t t0 = now_ns();
      for (size_t i = 0; i < take; i++) {
        ctx->buffer[ctx->buffer_len + i] = data[i];
      }
      g_stats.ns_update_copy += (now_ns() - t0);
    }

    ctx->buffer_len += take;
    data += take;
    len  -= take;

    if (ctx->buffer_len == 64) {
      uint64_t t0 = now_ns();
      sha1_transform(ctx, ctx->buffer);
      g_stats.ns_update_transform += (now_ns() - t0);
      ctx->buffer_len = 0;
    }
  }
}

static inline void sha1_final_pad(SHA1_CTX *ctx) {
  uint64_t t0 = now_ns();

  ctx->buffer[ctx->buffer_len++] = 0x80;

  if (ctx->buffer_len > 56) {
    while (ctx->buffer_len < 64) {
      ctx->buffer[ctx->buffer_len++] = 0x00;
    }
    sha1_transform(ctx, ctx->buffer);
    ctx->buffer_len = 0;
  }

  while (ctx->buffer_len < 56) {
    ctx->buffer[ctx->buffer_len++] = 0x00;
  }

  write_u64_be(ctx->buffer + 56, ctx->total_bits);
  sha1_transform(ctx, ctx->buffer);

  g_stats.ns_final_pad += (now_ns() - t0);
}

static inline void sha1_final(SHA1_CTX *ctx, uint8_t out[20]) {
  sha1_final_pad(ctx);

  write_u32_be(out +  0, ctx->h0);
  write_u32_be(out +  4, ctx->h1);
  write_u32_be(out +  8, ctx->h2);
  write_u32_be(out + 12, ctx->h3);
  write_u32_be(out + 16, ctx->h4);
}

static void print_hex(const uint8_t *bytes, size_t n) {
  for (size_t i = 0; i < n; i++) {
    printf("%02x", (unsigned)bytes[i]);
  }
  printf("\n");
}

static int sha1_file(const char *path, uint8_t out[20]) {
  FILE *fp = fopen(path, "rb");
  if (!fp) return 0;

  SHA1_CTX ctx;
  sha1_init(&ctx);

  uint8_t buf[4096];
  for (;;) {
    uint64_t t0 = now_ns();
    size_t r = fread(buf, 1, sizeof(buf), fp);
    g_stats.ns_io_read += (now_ns() - t0);

    if (r > 0) sha1_update(&ctx, buf, r);
    if (r < sizeof(buf)) break;
  }

  int ok = ferror(fp) ? 0 : 1;
  fclose(fp);
  if (!ok) return 0;

  sha1_final(&ctx, out);
  return 1;
}

static int sha1_stdin(uint8_t out[20]) {
  SHA1_CTX ctx;
  sha1_init(&ctx);

  uint8_t buf[4096];
  for (;;) {
    uint64_t t0 = now_ns();
    size_t r = fread(buf, 1, sizeof(buf), stdin);
    g_stats.ns_io_read += (now_ns() - t0);

    if (r > 0) sha1_update(&ctx, buf, r);
    if (r < sizeof(buf)) break;
  }
  if (ferror(stdin)) return 0;
  sha1_final(&ctx, out);
  return 1;
}

static void usage(const char *argv0) {
  fprintf(stderr,
    "usage:\n"
    "  %s \"text\"\n"
    "  %s -f path/to/file\n"
    "  echo -n \"abc\" | %s -s\n",
    argv0, argv0, argv0
  );
}

int main(int argc, char **argv) {
  uint8_t digest[20];

  if (argc == 2 && strcmp(argv[1], "-s") == 0) {
    if (!sha1_stdin(digest)) {
      fprintf(stderr, "failed to read stdin\n");
      return 1;
    }
    print_hex(digest, 20);
    print_stats();
    return 0;
  }

  if (argc == 3 && strcmp(argv[1], "-f") == 0) {
    if (!sha1_file(argv[2], digest)) {
      fprintf(stderr, "failed to hash file: %s\n", argv[2]);
      return 1;
    }
    print_hex(digest, 20);
    print_stats();
    return 0;
  }

  if (argc == 2) {
    const uint8_t *data = (const uint8_t*)argv[1];
    size_t len = strlen(argv[1]);

    SHA1_CTX ctx;
    sha1_init(&ctx);
    sha1_update(&ctx, data, len);
    sha1_final(&ctx, digest);

    print_hex(digest, 20);
    print_stats();
    return 0;
  }

  usage(argv[0]);
  return 1;
}
