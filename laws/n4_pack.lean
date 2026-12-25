import glean.speak
open glean

/-! closed-world N4 32-weight quantized slab packer/unpacker for frac (frac_n4_slab.h).
    packs 32 6-bit signed weights q[0..31] in [-32, 31] and 32-bit scale_bits into
    four 56-bit Pass H words b[0..3] reversibly; n4_pack_q32_back unpacks bit-for-bit. -/

world frac_n4 closed where
  registers
    b[k < 4]     : u64
    q[i < 32]    : i32
    scale[k < 1] : u32
    pad[k < 1]   : u32

/-- reversible 32x6-bit + 32-bit scale packing matching frac_n4_pack_q32 -/
law n4_pack_q32() of frac_n4 {
  b[0] ^= shll(scale[0] & 3, 54)
  b[1] ^= shll((scale[0] >> 2) & 3, 54)
  b[2] ^= shll((scale[0] >> 4) & 3, 54)
  b[3] ^= shll((scale[0] >> 6) & 67108863, 30)
  each i < 9 {
    b[0] ^= shll((q[i] + 32) & 63, 6 * i)
    b[1] ^= shll((q[9 + i] + 32) & 63, 6 * i)
    b[2] ^= shll((q[18 + i] + 32) & 63, 6 * i)
  }
  each i < 5 {
    b[3] ^= shll((q[27 + i] + 32) & 63, 6 * i)
  }
  scale[0] ^= (shrl(b[0], 54) & 3) | ((shrl(b[1], 54) & 3) << 2) | ((shrl(b[2], 54) & 3) << 4) | ((shrl(b[3], 30) & 67108863) << 6)
  each i < 9 {
    q[i] -= ((shrl(b[0], 6 * i) & 63) - 32)
    q[9 + i] -= ((shrl(b[1], 6 * i) & 63) - 32)
    q[18 + i] -= ((shrl(b[2], 6 * i) & 63) - 32)
  }
  each i < 5 {
    q[27 + i] -= ((shrl(b[3], 6 * i) & 63) - 32)
  }
}

def main : IO Unit := speak "" frac_n4 [n4_pack_q32.c]
