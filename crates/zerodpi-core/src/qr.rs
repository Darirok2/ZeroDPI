//! Pure-Rust ISO/IEC 18004 QR Code matrix generator and renderers (Byte mode, Versions 1..=40).

use anyhow::{Result, bail};

/// Supported QR error-correction levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrEcLevel {
    /// Low (~7% codeword recovery).
    L,
    /// Medium (~15% codeword recovery).
    M,
}

impl QrEcLevel {
    fn format_bits(self) -> u16 {
        match self {
            Self::L => 0b01,
            Self::M => 0b00,
        }
    }
}

/// Square QR code matrix (`size x size`, row-major `modules[y * size + x]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub size: usize,
    pub version: u8,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    /// Returns `true` if the module at `(x, y)` is dark (`false` if light or out of bounds).
    pub fn get(&self, x: usize, y: usize) -> bool {
        if x >= self.size || y >= self.size {
            return false;
        }
        self.modules[y * self.size + x]
    }
}

#[derive(Debug, Clone, Copy)]
struct EcBlockSpec {
    total_cw: usize,
    total_data_cw: usize,
    ec_cw_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
}

impl EcBlockSpec {
    const fn new(
        total_cw: usize,
        total_data_cw: usize,
        ec_cw_per_block: usize,
        g1_blocks: usize,
        g1_data_cw: usize,
        g2_blocks: usize,
        g2_data_cw: usize,
    ) -> Self {
        Self {
            total_cw,
            total_data_cw,
            ec_cw_per_block,
            g1_blocks,
            g1_data_cw,
            g2_blocks,
            g2_data_cw,
        }
    }

    fn max_byte_capacity(self, version: u8) -> usize {
        // Byte mode: 4-bit mode + (8-bit count for v1..=9, 16-bit count for v10..=40)
        let header_bits = if version <= 9 { 12 } else { 20 };
        (self.total_data_cw * 8 - header_bits) / 8
    }
}

const MIN_VERSION: u8 = 1;
const MAX_VERSION: u8 = 40;

/// ISO/IEC 18004 Table 9 EC block specifications for Versions 1..=40 (Level L).
const EC_SPECS_L: [EcBlockSpec; 40] = [
    EcBlockSpec::new(26, 19, 7, 1, 19, 0, 0),          // v1
    EcBlockSpec::new(44, 34, 10, 1, 34, 0, 0),         // v2
    EcBlockSpec::new(70, 55, 15, 1, 55, 0, 0),         // v3
    EcBlockSpec::new(100, 80, 20, 1, 80, 0, 0),        // v4
    EcBlockSpec::new(134, 108, 26, 1, 108, 0, 0),      // v5
    EcBlockSpec::new(172, 136, 18, 2, 68, 0, 0),       // v6
    EcBlockSpec::new(196, 156, 20, 2, 78, 0, 0),       // v7
    EcBlockSpec::new(242, 194, 24, 2, 97, 0, 0),       // v8
    EcBlockSpec::new(292, 232, 30, 2, 116, 0, 0),      // v9
    EcBlockSpec::new(346, 274, 18, 2, 68, 2, 69),      // v10
    EcBlockSpec::new(404, 324, 20, 4, 81, 0, 0),       // v11
    EcBlockSpec::new(466, 370, 24, 2, 92, 2, 93),      // v12
    EcBlockSpec::new(532, 428, 26, 4, 107, 0, 0),      // v13
    EcBlockSpec::new(581, 461, 30, 3, 115, 1, 116),    // v14
    EcBlockSpec::new(655, 523, 22, 5, 87, 1, 88),      // v15
    EcBlockSpec::new(733, 589, 24, 5, 98, 1, 99),      // v16
    EcBlockSpec::new(815, 647, 28, 1, 107, 5, 108),    // v17
    EcBlockSpec::new(901, 721, 30, 5, 120, 1, 121),    // v18
    EcBlockSpec::new(991, 795, 28, 3, 113, 4, 114),    // v19
    EcBlockSpec::new(1085, 861, 28, 3, 107, 5, 108),   // v20
    EcBlockSpec::new(1156, 932, 28, 4, 116, 4, 117),   // v21
    EcBlockSpec::new(1258, 1006, 28, 2, 111, 7, 112),  // v22
    EcBlockSpec::new(1364, 1094, 30, 4, 121, 5, 122),  // v23
    EcBlockSpec::new(1474, 1174, 30, 6, 117, 4, 118),  // v24
    EcBlockSpec::new(1588, 1276, 26, 8, 106, 4, 107),  // v25
    EcBlockSpec::new(1706, 1370, 28, 10, 114, 2, 115), // v26
    EcBlockSpec::new(1828, 1468, 30, 8, 122, 4, 123),  // v27
    EcBlockSpec::new(1921, 1531, 30, 3, 117, 10, 118), // v28
    EcBlockSpec::new(2051, 1631, 30, 7, 116, 7, 117),  // v29
    EcBlockSpec::new(2185, 1735, 30, 5, 115, 10, 116), // v30
    EcBlockSpec::new(2323, 1843, 30, 13, 115, 3, 116), // v31
    EcBlockSpec::new(2465, 1955, 30, 17, 115, 0, 0),   // v32
    EcBlockSpec::new(2611, 2071, 30, 17, 115, 1, 116), // v33
    EcBlockSpec::new(2761, 2191, 30, 13, 115, 6, 116), // v34
    EcBlockSpec::new(2876, 2306, 30, 12, 121, 7, 122), // v35
    EcBlockSpec::new(3034, 2434, 30, 6, 121, 14, 122), // v36
    EcBlockSpec::new(3196, 2566, 30, 17, 122, 4, 123), // v37
    EcBlockSpec::new(3362, 2702, 30, 4, 122, 18, 123), // v38
    EcBlockSpec::new(3532, 2812, 30, 20, 117, 4, 118), // v39
    EcBlockSpec::new(3706, 2956, 30, 19, 118, 6, 119), // v40
];

/// ISO/IEC 18004 Table 9 EC block specifications for Versions 1..=40 (Level M).
const EC_SPECS_M: [EcBlockSpec; 40] = [
    EcBlockSpec::new(26, 16, 10, 1, 16, 0, 0),        // v1
    EcBlockSpec::new(44, 28, 16, 1, 28, 0, 0),        // v2
    EcBlockSpec::new(70, 44, 26, 1, 44, 0, 0),        // v3
    EcBlockSpec::new(100, 64, 18, 2, 32, 0, 0),       // v4
    EcBlockSpec::new(134, 86, 24, 2, 43, 0, 0),       // v5
    EcBlockSpec::new(172, 108, 16, 4, 27, 0, 0),      // v6
    EcBlockSpec::new(196, 124, 18, 4, 31, 0, 0),      // v7
    EcBlockSpec::new(242, 154, 22, 2, 38, 2, 39),     // v8
    EcBlockSpec::new(292, 182, 22, 3, 36, 2, 37),     // v9
    EcBlockSpec::new(346, 216, 26, 4, 43, 1, 44),     // v10
    EcBlockSpec::new(404, 254, 30, 1, 50, 4, 51),     // v11
    EcBlockSpec::new(466, 290, 22, 6, 36, 2, 37),     // v12
    EcBlockSpec::new(532, 334, 22, 8, 37, 1, 38),     // v13
    EcBlockSpec::new(581, 365, 24, 4, 40, 5, 41),     // v14
    EcBlockSpec::new(655, 415, 24, 5, 41, 5, 42),     // v15
    EcBlockSpec::new(733, 453, 28, 7, 45, 3, 46),     // v16
    EcBlockSpec::new(815, 507, 28, 10, 46, 1, 47),    // v17
    EcBlockSpec::new(901, 563, 26, 9, 43, 4, 44),     // v18
    EcBlockSpec::new(991, 627, 26, 3, 44, 11, 45),    // v19
    EcBlockSpec::new(1085, 669, 26, 3, 41, 13, 42),   // v20
    EcBlockSpec::new(1156, 714, 26, 17, 42, 0, 0),    // v21
    EcBlockSpec::new(1258, 782, 28, 17, 46, 0, 0),    // v22
    EcBlockSpec::new(1364, 860, 28, 4, 47, 14, 48),   // v23
    EcBlockSpec::new(1474, 914, 28, 6, 45, 14, 46),   // v24
    EcBlockSpec::new(1588, 1000, 28, 8, 47, 13, 48),  // v25
    EcBlockSpec::new(1706, 1062, 28, 19, 46, 4, 47),  // v26
    EcBlockSpec::new(1828, 1128, 28, 22, 45, 3, 46),  // v27
    EcBlockSpec::new(1921, 1193, 28, 3, 45, 23, 46),  // v28
    EcBlockSpec::new(2051, 1267, 28, 21, 45, 7, 46),  // v29
    EcBlockSpec::new(2185, 1373, 28, 19, 47, 10, 48), // v30
    EcBlockSpec::new(2323, 1455, 28, 2, 46, 29, 47),  // v31
    EcBlockSpec::new(2465, 1541, 28, 10, 46, 23, 47), // v32
    EcBlockSpec::new(2611, 1631, 28, 14, 46, 21, 47), // v33
    EcBlockSpec::new(2761, 1725, 28, 14, 46, 23, 47), // v34
    EcBlockSpec::new(2876, 1812, 28, 12, 47, 26, 48), // v35
    EcBlockSpec::new(3034, 1914, 28, 6, 47, 34, 48),  // v36
    EcBlockSpec::new(3196, 1992, 28, 29, 46, 14, 47), // v37
    EcBlockSpec::new(3362, 2102, 28, 13, 46, 32, 47), // v38
    EcBlockSpec::new(3532, 2216, 28, 40, 47, 7, 48),  // v39
    EcBlockSpec::new(3706, 2334, 28, 18, 47, 31, 48), // v40
];

fn ec_spec(version: u8, ec: QrEcLevel) -> EcBlockSpec {
    let idx = (version - 1) as usize;
    match ec {
        QrEcLevel::L => EC_SPECS_L[idx],
        QrEcLevel::M => EC_SPECS_M[idx],
    }
}

fn alignment_coords(version: u8) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        14 => &[6, 26, 46, 66],
        15 => &[6, 26, 48, 70],
        16 => &[6, 26, 50, 74],
        17 => &[6, 30, 54, 78],
        18 => &[6, 30, 56, 82],
        19 => &[6, 30, 58, 86],
        20 => &[6, 34, 62, 90],
        21 => &[6, 28, 50, 72, 94],
        22 => &[6, 26, 50, 74, 98],
        23 => &[6, 30, 54, 78, 102],
        24 => &[6, 28, 54, 80, 106],
        25 => &[6, 32, 58, 84, 110],
        26 => &[6, 30, 58, 86, 114],
        27 => &[6, 34, 62, 90, 118],
        28 => &[6, 26, 50, 74, 98, 122],
        29 => &[6, 30, 54, 78, 102, 126],
        30 => &[6, 26, 52, 78, 104, 130],
        31 => &[6, 30, 56, 82, 108, 134],
        32 => &[6, 34, 60, 86, 112, 138],
        33 => &[6, 30, 58, 86, 114, 142],
        34 => &[6, 34, 62, 90, 118, 146],
        35 => &[6, 30, 54, 78, 102, 126, 150],
        36 => &[6, 24, 50, 76, 102, 128, 154],
        37 => &[6, 28, 54, 80, 106, 132, 158],
        38 => &[6, 32, 58, 84, 110, 136, 162],
        39 => &[6, 26, 54, 82, 110, 138, 166],
        40 => &[6, 30, 58, 86, 114, 142, 170],
        _ => &[],
    }
}

fn select_version(data_len: usize, ec: QrEcLevel) -> Result<(u8, EcBlockSpec)> {
    for v in MIN_VERSION..=MAX_VERSION {
        let spec = ec_spec(v, ec);
        if data_len <= spec.max_byte_capacity(v) {
            return Ok((v, spec));
        }
    }
    let max_cap = ec_spec(MAX_VERSION, ec).max_byte_capacity(MAX_VERSION);
    bail!(
        "QR payload length ({data_len} bytes) exceeds maximum Version {MAX_VERSION} capacity ({max_cap} bytes for EC level {ec:?})"
    );
}

/// Encodes `data` in ISO/IEC 18004 Byte mode (`0100`) at the smallest fitting version (1..=40).
pub fn encode_qr(data: &[u8], ec: QrEcLevel) -> Result<QrMatrix> {
    let (version, spec) = select_version(data.len(), ec)?;
    let data_codewords = encode_byte_mode_codewords(data, version, spec.total_data_cw);
    let interleaved = build_interleaved_codewords(&data_codewords, spec);

    let size = 17 + 4 * (version as usize);
    let mut base_modules = vec![false; size * size];
    let mut is_function = vec![false; size * size];

    place_function_patterns(version, size, &mut base_modules, &mut is_function);
    place_data_bits(size, &interleaved, &mut base_modules, &is_function);

    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_modules = Vec::new();

    for mask in 0..8u8 {
        let mut candidate = base_modules.clone();
        apply_mask(size, mask, &mut candidate, &is_function);
        place_format_info(size, ec, mask, &mut candidate);
        let penalty = compute_penalty(size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask;
            best_modules = candidate;
        }
    }
    let _ = best_mask;

    Ok(QrMatrix {
        size,
        version,
        modules: best_modules,
    })
}

fn encode_byte_mode_codewords(data: &[u8], version: u8, total_data_cw: usize) -> Vec<u8> {
    let total_bits = total_data_cw * 8;
    let mut bits = BitWriter::with_capacity(total_bits);

    // Mode indicator: Byte mode = 0100
    bits.push_bits(0b0100, 4);

    // Character count indicator
    let count_bits = if version <= 9 { 8 } else { 16 };
    bits.push_bits(data.len() as u32, count_bits);

    for &b in data {
        bits.push_bits(b as u32, 8);
    }

    // Terminator (up to 4 zero bits)
    let remaining = total_bits.saturating_sub(bits.bit_len());
    let term_bits = remaining.min(4);
    bits.push_bits(0, term_bits);

    // Pad to byte boundary
    let rem_mod8 = bits.bit_len() % 8;
    if rem_mod8 != 0 {
        bits.push_bits(0, 8 - rem_mod8);
    }

    let mut codewords = bits.into_bytes();
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while codewords.len() < total_data_cw {
        codewords.push(pad_bytes[pad_idx % 2]);
        pad_idx += 1;
    }
    codewords
}

struct BitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    fn with_capacity(bit_cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(bit_cap.div_ceil(8)),
            bit_len: 0,
        }
    }

    fn bit_len(&self) -> usize {
        self.bit_len
    }

    fn push_bits(&mut self, val: u32, count: usize) {
        for i in (0..count).rev() {
            let bit = ((val >> i) & 1) as u8;
            if self.bit_len.is_multiple_of(8) {
                self.bytes.push(bit << 7);
            } else {
                let shift = 7 - (self.bit_len % 8);
                if let Some(last) = self.bytes.last_mut() {
                    *last |= bit << shift;
                }
            }
            self.bit_len += 1;
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn build_interleaved_codewords(data: &[u8], spec: EcBlockSpec) -> Vec<u8> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut offset = 0usize;

    for _ in 0..spec.g1_blocks {
        data_blocks.push(&data[offset..offset + spec.g1_data_cw]);
        offset += spec.g1_data_cw;
    }
    for _ in 0..spec.g2_blocks {
        data_blocks.push(&data[offset..offset + spec.g2_data_cw]);
        offset += spec.g2_data_cw;
    }

    let gf = Gf256::new();
    let gen_poly = gf.generator_poly(spec.ec_cw_per_block);
    let ec_blocks: Vec<Vec<u8>> = data_blocks
        .iter()
        .map(|blk| gf.reed_solomon_remainder(blk, &gen_poly))
        .collect();

    let mut out = Vec::with_capacity(spec.total_cw);
    let max_data_len = spec.g1_data_cw.max(spec.g2_data_cw);
    for i in 0..max_data_len {
        for blk in &data_blocks {
            if i < blk.len() {
                out.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_cw_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

/// GF(256) arithmetic with primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
struct Gf256 {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256 {
    fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x = 1u16;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Self { exp, log }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        let sum = self.log[a as usize] as usize + self.log[b as usize] as usize;
        self.exp[sum]
    }

    fn generator_poly(&self, ec_len: usize) -> Vec<u8> {
        let mut poly = vec![1u8];
        for i in 0..ec_len {
            let root = self.exp[i];
            let mut next = vec![0u8; poly.len() + 1];
            for (idx, &coeff) in poly.iter().enumerate() {
                next[idx] ^= coeff;
                next[idx + 1] ^= self.mul(coeff, root);
            }
            poly = next;
        }
        poly
    }

    fn reed_solomon_remainder(&self, data: &[u8], gen_poly: &[u8]) -> Vec<u8> {
        let ec_len = gen_poly.len() - 1;
        let mut rem = vec![0u8; ec_len];
        for &byte in data {
            let factor = byte ^ rem[0];
            rem.copy_within(1.., 0);
            rem[ec_len - 1] = 0;
            if factor != 0 {
                for (r, &g) in rem.iter_mut().zip(&gen_poly[1..]) {
                    *r ^= self.mul(g, factor);
                }
            }
        }
        rem
    }
}

fn set_function_module(
    size: usize,
    x: usize,
    y: usize,
    dark: bool,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_function[idx] = true;
}

fn place_function_patterns(
    version: u8,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    // Three 7x7 finder patterns + 1-module white separators (8x8 corner regions)
    place_finder_and_separator(size, 0, 0, modules, is_function);
    place_finder_and_separator(size, size - 7, 0, modules, is_function);
    place_finder_and_separator(size, 0, size - 7, modules, is_function);

    // Alignment patterns (5x5)
    let coords = alignment_coords(version);
    for &cy in coords {
        for &cx in coords {
            let overlaps_tl = cx <= 8 && cy <= 8;
            let overlaps_tr = cx >= size - 8 && cy <= 8;
            let overlaps_bl = cx <= 8 && cy >= size - 8;
            if overlaps_tl || overlaps_tr || overlaps_bl {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let x = (cx as isize + dx) as usize;
                    let y = (cy as isize + dy) as usize;
                    let dark = dx.abs() == 2 || dy.abs() == 2 || (dx == 0 && dy == 0);
                    set_function_module(size, x, y, dark, modules, is_function);
                }
            }
        }
    }

    // Timing patterns (row 6 and column 6)
    for i in 8..(size - 8) {
        let dark = i.is_multiple_of(2);
        set_function_module(size, i, 6, dark, modules, is_function);
        set_function_module(size, 6, i, dark, modules, is_function);
    }

    // Dark module at (8, 4 * version + 9) == (8, size - 8)
    set_function_module(size, 8, size - 8, true, modules, is_function);

    // Reserve format info modules (populated per mask in place_format_info)
    for i in 0..=8 {
        if i != 6 {
            set_function_module(size, 8, i, false, modules, is_function);
            set_function_module(size, i, 8, false, modules, is_function);
        }
    }
    for i in (size - 8)..size {
        set_function_module(size, i, 8, false, modules, is_function);
    }
    for i in (size - 7)..size {
        set_function_module(size, 8, i, false, modules, is_function);
    }

    // Version information (Versions >= 7): BCH(18, 6) with polynomial 0x1f25
    if version >= 7 {
        let v_bits = encode_version_info(version);
        for i in 0..18usize {
            let dark = ((v_bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_function_module(size, b, a, dark, modules, is_function);
            set_function_module(size, a, b, dark, modules, is_function);
        }
    }
}

fn place_finder_and_separator(
    size: usize,
    fx: usize,
    fy: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    let x_start = fx.saturating_sub(1);
    let y_start = fy.saturating_sub(1);
    let x_end = (fx + 7).min(size - 1);
    let y_end = (fy + 7).min(size - 1);

    for y in y_start..=y_end {
        for x in x_start..=x_end {
            let in_finder = x >= fx && x < fx + 7 && y >= fy && y < fy + 7;
            let dark = if in_finder {
                let dx = x - fx;
                let dy = y - fy;
                dx == 0
                    || dx == 6
                    || dy == 0
                    || dy == 6
                    || ((2..=4).contains(&dx) && (2..=4).contains(&dy))
            } else {
                false
            };
            set_function_module(size, x, y, dark, modules, is_function);
        }
    }
}

fn encode_version_info(version: u8) -> u32 {
    let mut rem = (version as u32) << 12;
    for i in (12..=17).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x1f25 << (i - 12);
        }
    }
    ((version as u32) << 12) | rem
}

fn encode_format_info(ec: QrEcLevel, mask: u8) -> u16 {
    let data = (ec.format_bits() << 3) | (mask as u16 & 0b111);
    let mut rem = data << 10;
    for i in (10..=14).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x537 << (i - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn place_format_info(size: usize, ec: QrEcLevel, mask: u8, modules: &mut [bool]) {
    let fmt = encode_format_info(ec, mask);

    // Copy 1: top-left (around (0..=8, 8) and (8, 0..=8))
    for i in 0..15usize {
        let dark = ((fmt >> i) & 1) != 0;
        let (x, y) = match i {
            0..=5 => (8, i),
            6 => (8, 7),
            7 => (8, 8),
            8 => (7, 8),
            9..=14 => (14 - i, 8),
            _ => unreachable!(),
        };
        modules[y * size + x] = dark;
    }

    // Copy 2: top-right horizontal (bits 0..=7) and bottom-left vertical (bits 8..=14)
    for i in 0..15usize {
        let dark = ((fmt >> i) & 1) != 0;
        let (x, y) = if i < 8 {
            (size - 1 - i, 8)
        } else {
            (8, size - 15 + i)
        };
        modules[y * size + x] = dark;
    }
}

fn place_data_bits(size: usize, codewords: &[u8], modules: &mut [bool], is_function: &[bool]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut x = size as isize - 1;
    let mut upward = true;

    while x > 0 {
        if x == 6 {
            x -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2isize {
                let cx = (x - dx) as usize;
                let idx = y * size + cx;
                if !is_function[idx] {
                    let bit = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        let shift = 7 - (bit_idx % 8);
                        ((byte >> shift) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = bit;
                    bit_idx += 1;
                }
            }
        }
        x -= 2;
        upward = !upward;
    }
}

fn apply_mask(size: usize, mask: u8, modules: &mut [bool], is_function: &[bool]) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if is_function[idx] {
                continue;
            }
            let invert = match mask {
                0 => (x + y).is_multiple_of(2),
                1 => y.is_multiple_of(2),
                2 => x.is_multiple_of(3),
                3 => (x + y).is_multiple_of(3),
                4 => ((y / 2) + (x / 3)).is_multiple_of(2),
                5 => ((x * y) % 2 + (x * y) % 3) == 0,
                6 => (((x * y) % 2 + (x * y) % 3) % 2) == 0,
                7 => ((((x + y) % 2) + ((x * y) % 3)) % 2) == 0,
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn compute_penalty(size: usize, modules: &[bool]) -> u32 {
    let mut score = 0u32;

    // Rule 1: runs of >= 5 identical modules in rows and columns
    for y in 0..size {
        let mut run_color = modules[y * size];
        let mut run_len = 1u32;
        for x in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5);
        }
    }

    for x in 0..size {
        let mut run_color = modules[x];
        let mut run_len = 1u32;
        for y in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5);
        }
    }

    // Rule 2: 2x2 blocks of identical color
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = modules[y * size + x];
            if modules[y * size + (x + 1)] == c
                && modules[(y + 1) * size + x] == c
                && modules[(y + 1) * size + (x + 1)] == c
            {
                score += 3;
            }
        }
    }

    // Rule 3: 1:1:3:1:1 finder-like patterns with 4 light modules on either side (11-module window)
    const PAT_A: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const PAT_B: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    if size >= 11 {
        for y in 0..size {
            for x in 0..=(size - 11) {
                let row_slice = &modules[y * size + x..y * size + x + 11];
                if row_slice == PAT_A || row_slice == PAT_B {
                    score += 40;
                }
            }
        }
        for x in 0..size {
            for y in 0..=(size - 11) {
                let matches_a = (0..11).all(|k| modules[(y + k) * size + x] == PAT_A[k]);
                let matches_b = (0..11).all(|k| modules[(y + k) * size + x] == PAT_B[k]);
                if matches_a || matches_b {
                    score += 40;
                }
            }
        }
    }

    // Rule 4: dark module balance around 50%
    let total = modules.len() as u32;
    let dark = modules.iter().filter(|&&m| m).count() as u32;
    let k = (dark * 20).abs_diff(total * 10) / total;
    score += k * 10;

    score
}

/// Renders a QR matrix into compact Unicode half-block lines (`▀`, `▄`, `█`, ` `) with quiet zone = 2.
pub fn render_qr_terminal(qr: &QrMatrix) -> String {
    const QUIET: usize = 2;
    let total = qr.size + 2 * QUIET;
    let mut out = String::with_capacity(total.div_ceil(2) * (total + 1));

    let is_dark_padded = |px: usize, py: usize| -> bool {
        if px < QUIET || py < QUIET || px >= QUIET + qr.size || py >= QUIET + qr.size {
            false
        } else {
            qr.get(px - QUIET, py - QUIET)
        }
    };

    let mut py = 0usize;
    while py < total {
        if py > 0 {
            out.push('\n');
        }
        for px in 0..total {
            let top = is_dark_padded(px, py);
            let bot = if py + 1 < total {
                is_dark_padded(px, py + 1)
            } else {
                false
            };
            let ch = match (top, bot) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        py += 2;
    }
    out
}

/// Renders a QR matrix as a crisp standalone SVG string with a configurable quiet zone.
pub fn render_qr_svg(qr: &QrMatrix, quiet_zone: usize) -> String {
    use std::fmt::Write;

    let dim = qr.size + 2 * quiet_zone;
    let px_size = dim * 8;
    let mut path_data = String::new();

    for y in 0..qr.size {
        let mut x = 0usize;
        while x < qr.size {
            if !qr.get(x, y) {
                x += 1;
                continue;
            }
            let start_x = x;
            while x < qr.size && qr.get(x, y) {
                x += 1;
            }
            let run = x - start_x;
            let _ = write!(
                &mut path_data,
                "M{},{}h{}v1h-{}z",
                start_x + quiet_zone,
                y + quiet_zone,
                run,
                run
            );
        }
    }

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" width=\"{px_size}\" height=\"{px_size}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\"{path_data}\"/></svg>"
    )
}

#[cfg(test)]
mod tests {
    use zerodpi_engine::{
        BranchKind, BranchPolicy, DesyncAction, FoolingMode, SplitPos, StrategyGenome,
    };

    use super::*;
    use crate::sync_bundle::{
        SyncBundleV1, SyncRelayEndpoint, SyncTgProxyConfig, encode_sync_code,
    };

    fn assert_finder_7x7(qr: &QrMatrix, fx: usize, fy: usize) {
        for dy in 0..7usize {
            for dx in 0..7usize {
                let expected = dx == 0
                    || dx == 6
                    || dy == 0
                    || dy == 6
                    || ((2..=4).contains(&dx) && (2..=4).contains(&dy));
                assert_eq!(
                    qr.get(fx + dx, fy + dy),
                    expected,
                    "finder mismatch at ({}, {}) for origin ({fx}, {fy})",
                    fx + dx,
                    fy + dy
                );
            }
        }
    }

    #[test]
    fn test_ec_tables_match_free_module_capacities() {
        for v in MIN_VERSION..=MAX_VERSION {
            let size = 17 + 4 * (v as usize);
            let mut dummy_modules = vec![false; size * size];
            let mut is_function = vec![false; size * size];
            place_function_patterns(v, size, &mut dummy_modules, &mut is_function);
            let free_bits = is_function.iter().filter(|&&f| !f).count();
            let free_cw = free_bits / 8;

            for ec in [QrEcLevel::L, QrEcLevel::M] {
                let spec = ec_spec(v, ec);
                assert_eq!(
                    spec.total_cw, free_cw,
                    "v{v} {ec:?} total_cw mismatch: spec={}, free_cw={free_cw}",
                    spec.total_cw
                );
                assert_eq!(
                    spec.g1_blocks * spec.g1_data_cw + spec.g2_blocks * spec.g2_data_cw,
                    spec.total_data_cw,
                    "v{v} {ec:?} block data sum mismatch"
                );
                assert_eq!(
                    spec.total_data_cw + (spec.g1_blocks + spec.g2_blocks) * spec.ec_cw_per_block,
                    spec.total_cw,
                    "v{v} {ec:?} total codeword sum mismatch"
                );
            }
        }
    }

    #[test]
    fn test_qr_finder_dimensions_and_version_info() {
        // Version 1 (21x21)
        let small = encode_qr(b"HELLO", QrEcLevel::M).expect("encode small QR");
        assert_eq!(small.version, 1);
        assert_eq!(small.size, 21);
        assert_eq!(small.modules.len(), 21 * 21);
        assert_finder_7x7(&small, 0, 0);
        assert_finder_7x7(&small, small.size - 7, 0);
        assert_finder_7x7(&small, 0, small.size - 7);
        assert!(small.get(8, small.size - 8)); // dark module

        // Version >= 7 check (payload ~150 bytes -> Version 7+ at EC Level M)
        let medium_payload = vec![b'A'; 150];
        let v7_plus = encode_qr(&medium_payload, QrEcLevel::M).expect("encode v7+ QR");
        assert!(
            v7_plus.version >= 7,
            "expected v >= 7, got {}",
            v7_plus.version
        );
        assert_eq!(v7_plus.size, 21 + (v7_plus.version as usize - 1) * 4);
        assert_finder_7x7(&v7_plus, 0, 0);
        assert_finder_7x7(&v7_plus, v7_plus.size - 7, 0);
        assert_finder_7x7(&v7_plus, 0, v7_plus.size - 7);

        // Verify 18-bit BCH version info placement in both 6x3 and 3x6 regions
        let expected_vbits = encode_version_info(v7_plus.version);
        assert_eq!(encode_version_info(7), 0x07c94);
        for i in 0..18usize {
            let expected_dark = ((expected_vbits >> i) & 1) != 0;
            let a = v7_plus.size - 11 + (i % 3);
            let b = i / 3;
            assert_eq!(
                v7_plus.get(b, a),
                expected_dark,
                "bottom-left version bit {i}"
            );
            assert_eq!(
                v7_plus.get(a, b),
                expected_dark,
                "top-right version bit {i}"
            );
        }
    }

    #[test]
    fn test_qr_encode_real_sync_bundle_and_renderers() {
        let genome = StrategyGenome {
            id: "g1".to_string(),
            name: "Fast Split".to_string(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                fooling: vec![FoolingMode::BadSeq],
                split_pos: vec![SplitPos::Abs(2)],
                ttl: Some(4),
                ..Default::default()
            }],
        };

        let bundle = SyncBundleV1::from_genome(
            &genome,
            "windows",
            SyncTgProxyConfig {
                enabled: true,
                listen_addr: "127.0.0.1:1080".to_string(),
                relay_url: Some("https://relay.example.invalid".to_string()),
                split_client_hello: true,
            },
            vec!["discord.com".to_string(), "youtube.com".to_string()],
            vec![SyncRelayEndpoint {
                name: "eu-1".to_string(),
                url: "https://edge.example.invalid".to_string(),
                kind: "https".to_string(),
                auth_token: Some("secret-token".to_string()),
            }],
        )
        .expect("from_genome");

        let sync_code = encode_sync_code(&bundle, true).expect("encode_sync_code");
        let qr = encode_qr(sync_code.as_bytes(), QrEcLevel::L).expect("encode_qr for sync code");
        assert_eq!(qr.size, 21 + (qr.version as usize - 1) * 4);
        assert_finder_7x7(&qr, 0, 0);
        assert_finder_7x7(&qr, qr.size - 7, 0);
        assert_finder_7x7(&qr, 0, qr.size - 7);

        let term = render_qr_terminal(&qr);
        assert!(!term.is_empty());
        assert!(
            term.chars().any(|c| matches!(c, '▀' | '▄' | '█')),
            "terminal QR must contain Unicode half-blocks"
        );
        let expected_lines = (qr.size + 4).div_ceil(2);
        assert_eq!(term.lines().count(), expected_lines);

        let svg = render_qr_svg(&qr, 4);
        assert!(svg.starts_with("<svg "));
        assert!(svg.ends_with("</svg>"));
        assert!(svg.contains("xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("<path "));
    }

    #[test]
    fn test_qr_oversized_payload_returns_clear_error() {
        let too_big = vec![b'X'; 3000];
        let err = encode_qr(&too_big, QrEcLevel::L).expect_err("oversized payload must fail");
        assert!(err.to_string().contains("exceeds maximum"));
    }
}
