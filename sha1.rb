# sha1_pure_profile.rb - Pure Ruby SHA-1 + simple timing
# Usage:
#   ruby sha1_pure_profile.rb "abc"
#   ruby sha1_pure_profile.rb -f big.txt
#   echo -n "abc" | ruby sha1_pure_profile.rb -s

class PureSHA1
  MASK32 = 0xffffffff

  def initialize
    @h0 = 0x67452301
    @h1 = 0xefcdab89
    @h2 = 0x98badcfe
    @h3 = 0x10325476
    @h4 = 0xc3d2e1f0

    @total_bits = 0
    @buffer = +"".b

    @stats = Hash.new(0.0)
    @stats[:blocks] = 0
  end

  attr_reader :stats

  def update(data)
    data = data.b
    @total_bits += data.bytesize * 8

    t0 = now
    @buffer << data
    @stats[:update_append] += now - t0

    while @buffer.bytesize >= 64
      t1 = now
      block = @buffer.byteslice(0, 64)
      @buffer = @buffer.byteslice(64, @buffer.bytesize - 64) || +"".b
      @stats[:update_slice] += now - t1

      t2 = now
      transform(block)
      @stats[:update_transform] += now - t2
    end

    self
  end

  # finalize! を明示的に呼ばなくても hexdigest が取れるように、
  # 「状態コピーして finalize」する版も用意
  def digest
    dup = self.class.new
    dup.instance_variable_set(:@h0, @h0)
    dup.instance_variable_set(:@h1, @h1)
    dup.instance_variable_set(:@h2, @h2)
    dup.instance_variable_set(:@h3, @h3)
    dup.instance_variable_set(:@h4, @h4)
    dup.instance_variable_set(:@total_bits, @total_bits)
    dup.instance_variable_set(:@buffer, @buffer.dup)

    # digest 呼び出しの計測は混ぜない
    dup.instance_variable_set(:@stats, Hash.new(0.0))
    dup.stats[:blocks] = 0

    dup.finalize!
    dup.pack_digest
  end

  def hexdigest
    digest.unpack1("H*")
  end

  def finalize!
    t0 = now

    @buffer << "\x80".b
    while (@buffer.bytesize % 64) != 56
      @buffer << "\x00".b
    end
    @buffer << write_u64_be(@total_bits)

    while @buffer.bytesize >= 64
      block = @buffer.byteslice(0, 64)
      @buffer = @buffer.byteslice(64, @buffer.bytesize - 64) || +"".b
      transform(block)
    end

    @stats[:final_pad] += now - t0
  end

  def pack_digest
    write_u32_be(@h0) + write_u32_be(@h1) + write_u32_be(@h2) + write_u32_be(@h3) + write_u32_be(@h4)
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def rotl32(x, n)
    x &= MASK32
    ((x << n) | (x >> (32 - n))) & MASK32
  end

  def read_u32_be(bytes, off)
    ((bytes.getbyte(off)     << 24) |
     (bytes.getbyte(off + 1) << 16) |
     (bytes.getbyte(off + 2) <<  8) |
     (bytes.getbyte(off + 3) <<  0)) & MASK32
  end

  def write_u32_be(x)
    x &= MASK32
    [(x >> 24) & 0xff, (x >> 16) & 0xff, (x >> 8) & 0xff, x & 0xff].pack("C4")
  end

  def write_u64_be(x)
    [
      (x >> 56) & 0xff, (x >> 48) & 0xff, (x >> 40) & 0xff, (x >> 32) & 0xff,
      (x >> 24) & 0xff, (x >> 16) & 0xff, (x >>  8) & 0xff, (x >>  0) & 0xff
    ].pack("C8")
  end

  def transform(block)
    @stats[:blocks] += 1

    w = Array.new(80, 0)

    t0 = now
    16.times do |i|
      w[i] = read_u32_be(block, i * 4)
    end
    @stats[:tf_w0_15] += now - t0

    t1 = now
    16.upto(79) do |t|
      x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]
      w[t] = rotl32(x, 1)
    end
    @stats[:tf_w16_79] += now - t1

    a = @h0
    b = @h1
    c = @h2
    d = @h3
    e = @h4

    t2 = now
    0.upto(79) do |t|
      if t < 20
        f = (b & c) | ((~b) & d)
        k = 0x5a827999
      elsif t < 40
        f = b ^ c ^ d
        k = 0x6ed9eba1
      elsif t < 60
        f = (b & c) | (b & d) | (c & d)
        k = 0x8f1bbcdc
      else
        f = b ^ c ^ d
        k = 0xca62c1d6
      end

      # Rubyの ~ は「無限幅」っぽくなりうるので 32bit に丸める
      f &= MASK32
      temp = (rotl32(a, 5) + f + e + w[t] + k) & MASK32

      e = d
      d = c
      c = rotl32(b, 30)
      b = a
      a = temp
    end
    @stats[:tf_rounds] += now - t2

    t3 = now
    @h0 = (@h0 + a) & MASK32
    @h1 = (@h1 + b) & MASK32
    @h2 = (@h2 + c) & MASK32
    @h3 = (@h3 + d) & MASK32
    @h4 = (@h4 + e) & MASK32
    @stats[:tf_feed] += now - t3
  end
end

def print_stats(stats)
  total = 0.0
  stats.each do |k, v|
    total += v if k != :blocks
  end
  total = 1e-12 if total <= 0

  puts "\n--- profiling (approx) ---"
  puts "blocks: #{stats[:blocks]}"

  rows = [
    [:io_read,          stats[:io_read] || 0.0],
    [:update_append,    stats[:update_append] || 0.0],
    [:update_slice,     stats[:update_slice] || 0.0],
    [:update_transform, stats[:update_transform] || 0.0],
    [:tf_w0_15,         stats[:tf_w0_15] || 0.0],
    [:tf_w16_79,        stats[:tf_w16_79] || 0.0],
    [:tf_rounds,        stats[:tf_rounds] || 0.0],
    [:tf_feed,          stats[:tf_feed] || 0.0],
    [:final_pad,        stats[:final_pad] || 0.0],
  ]

  rows.each do |name, sec|
    ms = sec * 1000.0
    pct = (sec / total) * 100.0
    puts format("%-18s %12.3f ms  (%6.2f%%)", name, ms, pct)
  end

  puts format("%-18s %12.3f ms  (%6.2f%%)", :TOTAL, total * 1000.0, 100.0)
end

def usage(argv0)
  warn <<~TXT
    usage:
      ruby #{argv0} "text"
      ruby #{argv0} -f path/to/file
      echo -n "abc" | ruby #{argv0} -s
  TXT
end

if __FILE__ == $0
  if ARGV.length == 2 && ARGV[0] == "-f"
    path = ARGV[1]
    sha1 = PureSHA1.new

    File.open(path, "rb") do |f|
      loop do
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        chunk = f.read(4096)
        t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        sha1.stats[:io_read] += (t1 - t0)

        break if chunk.nil? || chunk.empty?
        sha1.update(chunk)
      end
    end

    # finalizeしてhexdigestを出したいので、
    # statsを残しつつ自分自身をfinalizeして出す
    sha1.finalize!
    puts sha1.pack_digest.unpack1("H*")
    print_stats(sha1.stats)
    exit 0
  end

  if ARGV.length == 1 && ARGV[0] == "-s"
    sha1 = PureSHA1.new

    loop do
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      chunk = STDIN.read(4096)
      t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sha1.stats[:io_read] += (t1 - t0)

      break if chunk.nil? || chunk.empty?
      sha1.update(chunk)
    end

    sha1.finalize!
    puts sha1.pack_digest.unpack1("H*")
    print_stats(sha1.stats)
    exit 0
  end

  if ARGV.length == 1
    sha1 = PureSHA1.new
    sha1.update(ARGV[0].b)
    sha1.finalize!
    puts sha1.pack_digest.unpack1("H*")
    print_stats(sha1.stats)
    exit 0
  end

  usage($0)
  exit 1
end
