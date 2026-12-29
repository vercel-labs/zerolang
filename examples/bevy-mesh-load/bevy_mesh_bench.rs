use std::env;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::time::Instant;

#[derive(Debug, PartialEq, Eq)]
enum AssetError {
    CorruptLz4(&'static str),
    CorruptBc1(&'static str),
    CorruptMeshIndex(&'static str),
    KernelLoad(&'static str),
}

// ============================================================================
// Safe fail-closed LZ4 block decoder and BC1 (DXT1) 4x4 block decoder
// ============================================================================

fn decode_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, AssetError> {
    if expected_len > 64 * 1024 * 1024 {
        return Err(AssetError::CorruptLz4("declared output size exceeds ceiling"));
    }
    let mut dst = Vec::with_capacity(expected_len);
    let mut ip = 0usize;
    while ip < src.len() {
        let token = src[ip];
        ip += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err(AssetError::CorruptLz4("truncated literal length"));
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len = lit_len
                    .checked_add(b)
                    .ok_or(AssetError::CorruptLz4("literal length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = ip
            .checked_add(lit_len)
            .ok_or(AssetError::CorruptLz4("literal span overflow"))?;
        if lit_end > src.len() {
            return Err(AssetError::CorruptLz4("literal exceeds input buffer"));
        }
        if dst.len().saturating_add(lit_len) > expected_len {
            return Err(AssetError::CorruptLz4("literal exceeds output capacity"));
        }
        dst.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;
        if ip == src.len() {
            break;
        }
        if ip + 2 > src.len() {
            return Err(AssetError::CorruptLz4("truncated match offset"));
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > dst.len() {
            return Err(AssetError::CorruptLz4("invalid match offset"));
        }
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                if ip >= src.len() {
                    return Err(AssetError::CorruptLz4("truncated match length"));
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len = match_len
                    .checked_add(b)
                    .ok_or(AssetError::CorruptLz4("match length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }
        if dst.len().saturating_add(match_len) > expected_len {
            return Err(AssetError::CorruptLz4("match exceeds output capacity"));
        }
        for _ in 0..match_len {
            let b = dst[dst.len() - offset];
            dst.push(b);
        }
    }
    if dst.len() != expected_len {
        return Err(AssetError::CorruptLz4("decoded length mismatch"));
    }
    Ok(dst)
}

fn encode_lz4_literals_only(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if raw.len() < 15 {
        out.push((raw.len() as u8) << 4);
    } else {
        out.push(0xf0);
        let mut extra = raw.len() - 15;
        while extra >= 255 {
            out.push(255);
            extra -= 255;
        }
        out.push(extra as u8);
    }
    out.extend_from_slice(raw);
    out
}

fn decode_bc1_rgba8(src: &[u8], width: u32, height: u32) -> Result<Vec<u8>, AssetError> {
    if width == 0 || height == 0 || (width & 3) != 0 || (height & 3) != 0 {
        return Err(AssetError::CorruptBc1("dimensions must be non-zero multiples of 4"));
    }
    if width > 16384 || height > 16384 {
        return Err(AssetError::CorruptBc1("dimensions exceed safety ceiling"));
    }
    let blocks_x = (width / 4) as usize;
    let blocks_y = (height / 4) as usize;
    let expected_src = blocks_x
        .checked_mul(blocks_y)
        .and_then(|n| n.checked_mul(8))
        .ok_or(AssetError::CorruptBc1("block count overflow"))?;
    if src.len() != expected_src {
        return Err(AssetError::CorruptBc1("truncated or mismatched BC1 byte length"));
    }
    let out_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or(AssetError::CorruptBc1("output size overflow"))?;
    let mut out = vec![0u8; out_len];
    let expand565 = |c: u16| -> [u8; 4] {
        let r = (((c >> 11) & 31) * 255 / 31) as u8;
        let g = (((c >> 5) & 63) * 255 / 63) as u8;
        let b = ((c & 31) * 255 / 31) as u8;
        [r, g, b, 255]
    };
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let boff = (by * blocks_x + bx) * 8;
            let c0 = u16::from_le_bytes([src[boff], src[boff + 1]]);
            let c1 = u16::from_le_bytes([src[boff + 2], src[boff + 3]]);
            let bits = u32::from_le_bytes([src[boff + 4], src[boff + 5], src[boff + 6], src[boff + 7]]);
            let p0 = expand565(c0);
            let p1 = expand565(c1);
            let mut pal = [p0, p1, [0, 0, 0, 255], [0, 0, 0, 255]];
            if c0 > c1 {
                for ch in 0..3 {
                    pal[2][ch] = ((2 * p0[ch] as u16 + p1[ch] as u16) / 3) as u8;
                    pal[3][ch] = ((p0[ch] as u16 + 2 * p1[ch] as u16) / 3) as u8;
                }
            } else {
                for ch in 0..3 {
                    pal[2][ch] = ((p0[ch] as u16 + p1[ch] as u16) / 2) as u8;
                }
                pal[3] = [0, 0, 0, 0];
            }
            for py in 0..4 {
                for px in 0..4 {
                    let code = ((bits >> (2 * (py * 4 + px))) & 3) as usize;
                    let ox = bx * 4 + px;
                    let oy = by * 4 + py;
                    let o = (oy * width as usize + ox) * 4;
                    out[o..o + 4].copy_from_slice(&pal[code]);
                }
            }
        }
    }
    Ok(out)
}

// ============================================================================
// Bevy-equivalent Rust mesh processing hot paths (safe Rust, rustc -O3)
// Mirrors bevy_mesh::Mesh::{compute_aabb, compute_smooth_normals, tangents}
// ============================================================================

#[inline(never)]
fn bevy_rust_aabb(positions: &[[f32; 3]], out6: &mut [f32; 6]) -> u32 {
    if positions.is_empty() {
        return 0;
    }
    let mut mn = positions[0];
    let mut mx = positions[0];
    for p in &positions[1..] {
        mn[0] = mn[0].min(p[0]);
        mn[1] = mn[1].min(p[1]);
        mn[2] = mn[2].min(p[2]);
        mx[0] = mx[0].max(p[0]);
        mx[1] = mx[1].max(p[1]);
        mx[2] = mx[2].max(p[2]);
    }
    out6[0] = mn[0];
    out6[1] = mn[1];
    out6[2] = mn[2];
    out6[3] = mx[0];
    out6[4] = mx[1];
    out6[5] = mx[2];
    1
}

#[inline(never)]
fn bevy_rust_smooth_normals(
    positions: &[[f32; 3]],
    indices: &[u32],
    normals: &mut [[f32; 3]],
) -> Result<(), AssetError> {
    if indices.len() % 3 != 0 || normals.len() != positions.len() {
        return Err(AssetError::CorruptMeshIndex("invalid index or normal count"));
    }
    if positions.is_empty() {
        return if indices.is_empty() {
            Ok(())
        } else {
            Err(AssetError::CorruptMeshIndex("indices present for empty mesh"))
        };
    }
    for n in normals.iter_mut() {
        *n = [0.0, 0.0, 0.0];
    }
    let nv = positions.len();
    for tri in indices.chunks_exact(3) {
        let i0 = tri[0] as usize;
        let i1 = tri[1] as usize;
        let i2 = tri[2] as usize;
        if i0 >= nv || i1 >= nv || i2 >= nv {
            return Err(AssetError::CorruptMeshIndex("triangle index out of bounds"));
        }
        let p0 = positions[i0];
        let p1 = positions[i1];
        let p2 = positions[i2];
        let e1 = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
        let e2 = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
        let fn_ = [
            e1[1] * e2[2] - e1[2] * e2[1],
            e1[2] * e2[0] - e1[0] * e2[2],
            e1[0] * e2[1] - e1[1] * e2[0],
        ];
        for &idx in &[i0, i1, i2] {
            normals[idx][0] += fn_[0];
            normals[idx][1] += fn_[1];
            normals[idx][2] += fn_[2];
        }
    }
    for n in normals.iter_mut() {
        let l2 = n[0] * n[0] + n[1] * n[1] + n[2] * n[2];
        if l2 > 1.1754944e-38f32 {
            let inv = 1.0f32 / l2.sqrt();
            n[0] *= inv;
            n[1] *= inv;
            n[2] *= inv;
        } else {
            *n = [0.0, 0.0, 0.0];
        }
    }
    Ok(())
}

#[inline(never)]
fn bevy_rust_tangents(
    positions: &[[f32; 3]],
    normals: &[[f32; 3]],
    uvs: &[[f32; 2]],
    indices: &[u32],
    tan_bitan: &mut [[f32; 6]],
    tangents_out: &mut [[f32; 4]],
) -> Result<(), AssetError> {
    let nv = positions.len();
    if indices.len() % 3 != 0 || normals.len() != nv || uvs.len() != nv || tan_bitan.len() != nv || tangents_out.len() != nv {
        return Err(AssetError::CorruptMeshIndex("mismatched attribute spans"));
    }
    if nv == 0 {
        return if indices.is_empty() {
            Ok(())
        } else {
            Err(AssetError::CorruptMeshIndex("indices present for empty mesh"))
        };
    }
    for tb in tan_bitan.iter_mut() {
        *tb = [0.0; 6];
    }
    for tri in indices.chunks_exact(3) {
        let i0 = tri[0] as usize;
        let i1 = tri[1] as usize;
        let i2 = tri[2] as usize;
        if i0 >= nv || i1 >= nv || i2 >= nv {
            return Err(AssetError::CorruptMeshIndex("triangle index out of bounds"));
        }
        let p0 = positions[i0];
        let p1 = positions[i1];
        let p2 = positions[i2];
        let uv0 = uvs[i0];
        let uv1 = uvs[i1];
        let uv2 = uvs[i2];
        let e1 = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
        let e2 = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
        let du1 = uv1[0] - uv0[0];
        let dv1 = uv1[1] - uv0[1];
        let du2 = uv2[0] - uv0[0];
        let dv2 = uv2[1] - uv0[1];
        let det = du1 * dv2 - du2 * dv1;
        if det * det > 1.65e-24f32 {
            let inv = 1.0f32 / det;
            let tx = (e1[0] * dv2 - e2[0] * dv1) * inv;
            let ty = (e1[1] * dv2 - e2[1] * dv1) * inv;
            let tz = (e1[2] * dv2 - e2[2] * dv1) * inv;
            let bx = (e2[0] * du1 - e1[0] * du2) * inv;
            let by = (e2[1] * du1 - e1[1] * du2) * inv;
            let bz = (e2[2] * du1 - e1[2] * du2) * inv;
            for &idx in &[i0, i1, i2] {
                tan_bitan[idx][0] += tx;
                tan_bitan[idx][1] += ty;
                tan_bitan[idx][2] += tz;
                tan_bitan[idx][3] += bx;
                tan_bitan[idx][4] += by;
                tan_bitan[idx][5] += bz;
            }
        }
    }
    for i in 0..nv {
        let n = normals[i];
        let tb = tan_bitan[i];
        let d = n[0] * tb[0] + n[1] * tb[1] + n[2] * tb[2];
        let ox = tb[0] - n[0] * d;
        let oy = tb[1] - n[1] * d;
        let oz = tb[2] - n[2] * d;
        let l2 = ox * ox + oy * oy + oz * oz;
        let (ux, uy, uz) = if l2 > 1.1754944e-38f32 {
            let inv = 1.0f32 / l2.sqrt();
            (ox * inv, oy * inv, oz * inv)
        } else {
            (1.0, 0.0, 0.0)
        };
        let cx = n[1] * tb[2] - n[2] * tb[1];
        let cy = n[2] * tb[0] - n[0] * tb[2];
        let cz = n[0] * tb[1] - n[1] * tb[0];
        let w = if cx * tb[3] + cy * tb[4] + cz * tb[5] < 0.0 {
            -1.0
        } else {
            1.0
        };
        tangents_out[i] = [ux, uy, uz, w];
    }
    Ok(())
}

// ============================================================================
// Linked best-C (clang -O3) comparator
// ============================================================================

extern "C" {
    fn c_mesh_aabb(pos: *const f32, n_verts: u32, out6: *mut f32) -> u32;
    fn c_mesh_smooth_normals(pos: *const f32, idx: *const u32, out: *mut f32, nv: u32, ni: u32) -> u32;
    fn c_mesh_tangents_accum(pos: *const f32, uv: *const f32, idx: *const u32, tb: *mut f32, nv: u32, ni: u32) -> u32;
    fn c_mesh_tangents_ortho(nrm: *const f32, tb: *const f32, out: *mut f32, nv: u32) -> u32;
}

// ============================================================================
// W^X zerolang catalog loader (Linux x86-64 / Linux arm64 / macOS arm64)
// ============================================================================

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    #[cfg(target_os = "linux")]
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    #[cfg(target_os = "macos")]
    fn pthread_jit_write_protect_np(enabled: i32);
    #[cfg(target_os = "macos")]
    fn sys_icache_invalidate(start: *mut u8, len: usize);
}

fn parse_hex_file(path: &PathBuf) -> Result<Vec<u8>, AssetError> {
    let text = fs::read_to_string(path).map_err(|_| AssetError::KernelLoad("cannot read code.hex"))?;
    let mut bytes = Vec::new();
    for line in text.lines() {
        let code_part = line.split(';').next().unwrap_or("");
        let after_colon = match code_part.split_once(':') {
            Some((_, rest)) => rest,
            None => code_part,
        };
        for tok in after_colon.split_whitespace() {
            let b = u8::from_str_radix(tok, 16)
                .map_err(|_| AssetError::KernelLoad("invalid hex byte"))?;
            bytes.push(b);
        }
    }
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(AssetError::KernelLoad("unexpected kernel byte size"));
    }
    Ok(bytes)
}

fn map_wx_kernel(code: &[u8]) -> Result<*const u8, AssetError> {
    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE: i32 = 0x0002;
    #[cfg(target_os = "macos")]
    const MAP_ANON: i32 = 0x1000;
    #[cfg(target_os = "macos")]
    const MAP_JIT: i32 = 0x0800;
    #[cfg(target_os = "linux")]
    const MAP_ANON: i32 = 0x0020;

    unsafe {
        #[cfg(target_os = "macos")]
        {
            let mem = mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANON | MAP_JIT,
                -1,
                0,
            );
            if mem.is_null() || (mem as isize) == -1 {
                return Err(AssetError::KernelLoad("mmap MAP_JIT failed"));
            }
            pthread_jit_write_protect_np(0);
            ptr::copy_nonoverlapping(code.as_ptr(), mem, code.len());
            pthread_jit_write_protect_np(1);
            sys_icache_invalidate(mem, code.len());
            Ok(mem as *const u8)
        }
        #[cfg(target_os = "linux")]
        {
            let mem = mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            );
            if mem.is_null() || (mem as isize) == -1 {
                return Err(AssetError::KernelLoad("mmap failed"));
            }
            ptr::copy_nonoverlapping(code.as_ptr(), mem, code.len());
            if mprotect(mem, 4096, PROT_READ | PROT_EXEC) != 0 {
                return Err(AssetError::KernelLoad("mprotect R+X failed"));
            }
            Ok(mem as *const u8)
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct ZeroKernels {
    aabb: Option<extern "C" fn(*const f32, u32, *mut f32) -> u32>,
    normals: Option<extern "C" fn(*const f32, *const u32, *mut f32, u32, u32) -> u32>,
    tan_accum: Option<extern "C" fn(*const f32, *const f32, *const u32, *mut f32, u32, u32) -> u32>,
    tan_ortho: Option<extern "C" fn(*const f32, *const f32, *mut f32, u32) -> u32>,
    total_bytes: usize,
    loaded_count: usize,
}

#[cfg(target_arch = "aarch64")]
struct ZeroKernels {
    aabb: Option<extern "C" fn(*const f32, u64, *mut f32) -> u32>,
    normals: Option<extern "C" fn(*const f32, *const u32, *mut f32, u64, u64) -> u32>,
    tan_accum: Option<extern "C" fn(*const f32, *const f32, *const u32, *mut f32, u64, u64) -> u32>,
    tan_ortho: Option<extern "C" fn(*const f32, *const f32, *mut f32, u64) -> u32>,
    total_bytes: usize,
    loaded_count: usize,
}

fn load_optional_kernel(path: &PathBuf) -> Result<Option<(*const u8, usize)>, AssetError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = parse_hex_file(path)?;
    let len = bytes.len();
    let ptr = map_wx_kernel(&bytes)?;
    Ok(Some((ptr, len)))
}

impl ZeroKernels {
    fn load(root: &PathBuf) -> Result<Self, AssetError> {
        #[cfg(target_arch = "x86_64")]
        let (dom, sub) = ("geom/x86_64", "x86_64/code.hex");
        #[cfg(target_arch = "aarch64")]
        let (dom, sub) = ("geom/arm64", "aarch64/code.hex");

        let mut total_bytes = 0usize;
        let mut loaded_count = 0usize;

        let aabb = match load_optional_kernel(&root.join(format!("catalog/{dom}/mesh_aabb@0.0.0/{sub}")))? {
            Some((p, n)) => { total_bytes += n; loaded_count += 1; Some(unsafe { std::mem::transmute(p) }) }
            None => None,
        };
        let normals = match load_optional_kernel(&root.join(format!("catalog/{dom}/mesh_smooth_normals@0.0.0/{sub}")))? {
            Some((p, n)) => { total_bytes += n; loaded_count += 1; Some(unsafe { std::mem::transmute(p) }) }
            None => None,
        };
        let tan_accum = match load_optional_kernel(&root.join(format!("catalog/{dom}/mesh_tangents_accum@0.0.0/{sub}")))? {
            Some((p, n)) => { total_bytes += n; loaded_count += 1; Some(unsafe { std::mem::transmute(p) }) }
            None => None,
        };
        let tan_ortho = match load_optional_kernel(&root.join(format!("catalog/{dom}/mesh_tangents_ortho@0.0.0/{sub}")))? {
            Some((p, n)) => { total_bytes += n; loaded_count += 1; Some(unsafe { std::mem::transmute(p) }) }
            None => None,
        };

        Ok(Self { aabb, normals, tan_accum, tan_ortho, total_bytes, loaded_count })
    }

    fn has_tangents(&self) -> bool {
        self.tan_accum.is_some() && self.tan_ortho.is_some()
    }

    #[inline(always)]
    fn run_aabb(&self, pos: &[[f32; 3]], out6: &mut [f32; 6]) -> Option<u32> {
        let f = self.aabb?;
        #[cfg(target_arch = "x86_64")]
        {
            Some(f(pos.as_ptr() as *const f32, pos.len() as u32, out6.as_mut_ptr()))
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(f(pos.as_ptr() as *const f32, (pos.len() * 12) as u64, out6.as_mut_ptr()))
        }
    }

    #[inline(always)]
    fn run_normals(&self, pos: &[[f32; 3]], idx: &[u32], out: &mut [[f32; 3]]) -> Option<u32> {
        let f = self.normals?;
        #[cfg(target_arch = "x86_64")]
        {
            Some(f(
                pos.as_ptr() as *const f32,
                idx.as_ptr(),
                out.as_mut_ptr() as *mut f32,
                pos.len() as u32,
                idx.len() as u32,
            ))
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(f(
                pos.as_ptr() as *const f32,
                idx.as_ptr(),
                out.as_mut_ptr() as *mut f32,
                pos.len() as u64,
                idx.len() as u64,
            ))
        }
    }

    #[inline(always)]
    fn run_tangents(
        &self,
        pos: &[[f32; 3]],
        nrm: &[[f32; 3]],
        uv: &[[f32; 2]],
        idx: &[u32],
        tb: &mut [[f32; 6]],
        out: &mut [[f32; 4]],
    ) -> Option<u32> {
        let fa = self.tan_accum?;
        let fo = self.tan_ortho?;
        #[cfg(target_arch = "x86_64")]
        {
            let r = fa(
                pos.as_ptr() as *const f32,
                uv.as_ptr() as *const f32,
                idx.as_ptr(),
                tb.as_mut_ptr() as *mut f32,
                pos.len() as u32,
                idx.len() as u32,
            );
            if r != 0 {
                return Some(r);
            }
            Some(fo(
                nrm.as_ptr() as *const f32,
                tb.as_ptr() as *const f32,
                out.as_mut_ptr() as *mut f32,
                pos.len() as u32,
            ))
        }
        #[cfg(target_arch = "aarch64")]
        {
            let nv = pos.len() as u64;
            let ni = idx.len() as u64;
            let r = fa(
                pos.as_ptr() as *const f32,
                uv.as_ptr() as *const f32,
                idx.as_ptr(),
                tb.as_mut_ptr() as *mut f32,
                nv,
                ni,
            );
            if r != 0 {
                return Some(r);
            }
            Some(fo(
                nrm.as_ptr() as *const f32,
                tb.as_ptr() as *const f32,
                out.as_mut_ptr() as *mut f32,
                nv,
            ))
        }
    }
}

struct MeshFixture {
    positions: Vec<[f32; 3]>,
    uvs: Vec<[f32; 2]>,
    indices: Vec<u32>,
}

fn build_mesh_fixture(grid: usize) -> MeshFixture {
    let nv = grid * grid;
    let mut positions = Vec::with_capacity(nv);
    let mut uvs = Vec::with_capacity(nv);
    for y in 0..grid {
        for x in 0..grid {
            let fx = x as f32;
            let fy = y as f32;
            let fz = (fx * 0.1).sin() * (fy * 0.1).cos() * 3.0;
            positions.push([fx, fy, fz]);
            uvs.push([fx / grid as f32, fy / grid as f32]);
        }
    }
    let mut indices = Vec::with_capacity((grid - 1) * (grid - 1) * 6);
    for y in 0..(grid - 1) {
        for x in 0..(grid - 1) {
            let v0 = (y * grid + x) as u32;
            let v1 = v0 + 1;
            let v2 = v0 + grid as u32;
            let v3 = v2 + 1;
            indices.extend_from_slice(&[v0, v1, v3, v0, v3, v2]);
        }
    }
    MeshFixture { positions, uvs, indices }
}

fn checked_max_abs_err(label: &str, a: f32, b: f32, cur: f32) -> Result<f32, String> {
    if !a.is_finite() || !b.is_finite() {
        return Err(format!("{label} produced non-finite value: a={a}, b={b}"));
    }
    let diff = (a - b).abs();
    if !diff.is_finite() {
        return Err(format!("{label} produced non-finite diff: a={a}, b={b}"));
    }
    Ok(if diff > cur { diff } else { cur })
}

fn run_safety_suite(zk: &ZeroKernels) -> Result<(), String> {
    let lz4_attacks: &[(&str, &[u8], usize)] = &[
        ("truncated_literal_len", &[0xf0, 0xff], 1024),
        ("literal_overruns_src", &[0x50, 1, 2, 3], 5),
        ("zero_match_offset", &[0x10, 0xaa, 0x00, 0x00], 16),
        ("oob_match_offset", &[0x10, 0xaa, 0x05, 0x00], 16),
        ("match_overruns_dst", &[0x10, 0xaa, 0x01, 0x00], 3),
    ];
    for &(name, payload, exp) in lz4_attacks {
        match decode_lz4_block(payload, exp) {
            Err(AssetError::CorruptLz4(_)) => {}
            other => return Err(format!("LZ4 attack {name} was not refused: {other:?}")),
        }
    }

    let bc1_attacks: &[(&str, &[u8], u32, u32)] = &[
        ("truncated_block", &[0u8; 7], 4, 4),
        ("non_mult4_dim", &[0u8; 8], 5, 4),
        ("short_block_stream", &[0u8; 16], 16, 16),
        ("oversized_dim", &[0u8; 8], 32768, 32768),
    ];
    for &(name, payload, w, h) in bc1_attacks {
        match decode_bc1_rgba8(payload, w, h) {
            Err(AssetError::CorruptBc1(_)) => {}
            other => return Err(format!("BC1 attack {name} was not refused: {other:?}")),
        }
    }

    let pos3 = [[0.0f32, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0]];
    let uv3 = [[0.0f32, 0.0], [1.0, 0.0], [0.0, 1.0]];
    let mut nrm3 = [[0.0f32; 3]; 3];
    let mut tb3 = [[0.0f32; 6]; 3];
    let mut tan3 = [[0.0f32; 4]; 3];

    let bad_idx_oob = [0u32, 1, 3];
    let bad_idx_max = [0u32, 1, u32::MAX];
    let bad_idx_trunc = [0u32, 1];
    for &(name, idx) in &[
        ("oob_index_eq_nv", &bad_idx_oob[..]),
        ("sentinel_u32_max", &bad_idx_max[..]),
        ("truncated_not_mult3", &bad_idx_trunc[..]),
    ] {
        if let Some(rn) = zk.run_normals(&pos3, idx, &mut nrm3) {
            if rn != 1 {
                return Err(format!("zerolang mesh_smooth_normals failed to refuse {name}: rc={rn}"));
            }
        }
        if let Some(rt) = zk.run_tangents(&pos3, &nrm3, &uv3, idx, &mut tb3, &mut tan3) {
            if rt != 1 {
                return Err(format!("zerolang mesh_tangents failed to refuse {name}: rc={rt}"));
            }
        }
        if bevy_rust_smooth_normals(&pos3, idx, &mut nrm3).is_ok() {
            return Err(format!("Rust smooth normals failed to refuse {name}"));
        }
        if bevy_rust_tangents(&pos3, &nrm3, &uv3, idx, &mut tb3, &mut tan3).is_ok() {
            return Err(format!("Rust tangents failed to refuse {name}"));
        }
    }
    let empty_pos: &[[f32; 3]] = &[];
    let mut empty_nrm: Vec<[f32; 3]> = Vec::new();
    if let Some(rn) = zk.run_normals(empty_pos, &[0, 0, 0], &mut empty_nrm) {
        if rn != 1 {
            return Err("zerolang mesh_smooth_normals failed to refuse empty positions with non-empty indices".into());
        }
    }
    if bevy_rust_smooth_normals(empty_pos, &[0, 0, 0], &mut empty_nrm).is_ok() {
        return Err("Rust smooth normals failed to refuse empty positions with non-empty indices".into());
    }

    let mesh = build_mesh_fixture(32);
    let raw_idx_bytes: Vec<u8> = mesh.indices.iter().flat_map(|v| v.to_le_bytes()).collect();
    let lz4_blob = encode_lz4_literals_only(&raw_idx_bytes);
    let decoded_idx_bytes = decode_lz4_block(&lz4_blob, raw_idx_bytes.len())
        .map_err(|e| format!("valid LZ4 decode failed: {e:?}"))?;
    if decoded_idx_bytes != raw_idx_bytes {
        return Err("LZ4 round-trip mismatch".into());
    }
    let valid_bc1 = [0x00, 0xf8, 0x1f, 0x00, 0xaa, 0x55, 0x00, 0xff];
    let rgba = decode_bc1_rgba8(&valid_bc1, 4, 4).map_err(|e| format!("valid BC1 decode failed: {e:?}"))?;
    if rgba.len() != 64 {
        return Err("unexpected BC1 decoded size".into());
    }

    let nv = mesh.positions.len();
    let mut aabb_r = [0.0f32; 6];
    let mut aabb_c = [0.0f32; 6];
    let mut aabb_z = [0.0f32; 6];
    bevy_rust_aabb(&mesh.positions, &mut aabb_r);
    unsafe { c_mesh_aabb(mesh.positions.as_ptr() as *const f32, nv as u32, aabb_c.as_mut_ptr()); }
    if !aabb_r.iter().all(|v| v.is_finite()) || !aabb_c.iter().all(|v| v.is_finite()) || aabb_r != aabb_c {
        return Err(format!("AABB Rust/C mismatch: rust={aabb_r:?} c={aabb_c:?}"));
    }
    if let Some(rc) = zk.run_aabb(&mesh.positions, &mut aabb_z) {
        if rc != 1 || !aabb_z.iter().all(|v| v.is_finite()) || aabb_r != aabb_z || aabb_c != aabb_z {
            return Err(format!("AABB mismatch: rc={rc} rust={aabb_r:?} c={aabb_c:?} zero={aabb_z:?}"));
        }
    }

    // Verify the finite-parity helper refuses NaN and Inf inputs fail-closed.
    if checked_max_abs_err("nan_guard", 0.0, f32::NAN, 0.0).is_ok()
        || checked_max_abs_err("inf_guard", 0.0, f32::INFINITY, 0.0).is_ok()
    {
        return Err("checked_max_abs_err failed to reject NaN/Inf".into());
    }

    let mut nrm_r = vec![[0.0f32; 3]; nv];
    let mut nrm_c = vec![[0.0f32; 3]; nv];
    let mut nrm_z = vec![[0.0f32; 3]; nv];
    bevy_rust_smooth_normals(&mesh.positions, &mesh.indices, &mut nrm_r).unwrap();
    unsafe {
        c_mesh_smooth_normals(
            mesh.positions.as_ptr() as *const f32,
            mesh.indices.as_ptr(),
            nrm_c.as_mut_ptr() as *mut f32,
            nv as u32,
            mesh.indices.len() as u32,
        );
    }
    let mut max_nrm_err = 0.0f32;
    for i in 0..nv {
        for k in 0..3 {
            max_nrm_err = checked_max_abs_err("normals(rust,c)", nrm_r[i][k], nrm_c[i][k], max_nrm_err)?;
        }
    }
    if let Some(rc) = zk.run_normals(&mesh.positions, &mesh.indices, &mut nrm_z) {
        if rc != 0 {
            return Err(format!("zerolang mesh_smooth_normals returned {rc}"));
        }
        for i in 0..nv {
            for k in 0..3 {
                max_nrm_err = checked_max_abs_err("normals(rust,zero)", nrm_r[i][k], nrm_z[i][k], max_nrm_err)?;
                max_nrm_err = checked_max_abs_err("normals(c,zero)", nrm_c[i][k], nrm_z[i][k], max_nrm_err)?;
            }
        }
    } else {
        nrm_z.copy_from_slice(&nrm_r);
    }
    if !max_nrm_err.is_finite() || max_nrm_err > 1e-5 {
        return Err(format!("normals max_err too large: {max_nrm_err}"));
    }

    let mut tb = vec![[0.0f32; 6]; nv];
    let mut tan_r = vec![[0.0f32; 4]; nv];
    let mut tan_c = vec![[0.0f32; 4]; nv];
    let mut tan_z = vec![[0.0f32; 4]; nv];
    bevy_rust_tangents(&mesh.positions, &nrm_r, &mesh.uvs, &mesh.indices, &mut tb, &mut tan_r).unwrap();
    unsafe {
        c_mesh_tangents_accum(
            mesh.positions.as_ptr() as *const f32,
            mesh.uvs.as_ptr() as *const f32,
            mesh.indices.as_ptr(),
            tb.as_mut_ptr() as *mut f32,
            nv as u32,
            mesh.indices.len() as u32,
        );
        c_mesh_tangents_ortho(
            nrm_c.as_ptr() as *const f32,
            tb.as_ptr() as *const f32,
            tan_c.as_mut_ptr() as *mut f32,
            nv as u32,
        );
    }
    let mut max_tan_err = 0.0f32;
    for i in 0..nv {
        for k in 0..4 {
            max_tan_err = checked_max_abs_err("tangents(rust,c)", tan_r[i][k], tan_c[i][k], max_tan_err)?;
        }
    }
    if let Some(rc) = zk.run_tangents(&mesh.positions, &nrm_z, &mesh.uvs, &mesh.indices, &mut tb, &mut tan_z) {
        if rc != 0 {
            return Err(format!("zerolang mesh_tangents returned {rc}"));
        }
        for i in 0..nv {
            for k in 0..4 {
                max_tan_err = checked_max_abs_err("tangents(rust,zero)", tan_r[i][k], tan_z[i][k], max_tan_err)?;
                max_tan_err = checked_max_abs_err("tangents(c,zero)", tan_c[i][k], tan_z[i][k], max_tan_err)?;
            }
        }
    }
    if !max_tan_err.is_finite() || max_tan_err > 1e-5 {
        return Err(format!("tangents max_err too large: {max_tan_err}"));
    }

    println!(
        "SAFETY PASS: 5/5 corrupt LZ4 refused, 4/4 corrupt BC1 refused, 7/7 corrupt mesh index/span attacks refused (loaded_zero_kernels={}/4), round-trip AABB err=0.0, normals max_err={max_nrm_err:.2e}, tangents max_err={max_tan_err:.2e}",
        zk.loaded_count
    );
    Ok(())
}

struct PairedStats {
    median_a_us: f64,
    median_b_us: f64,
    geom_speedup: f64,
    ci95_lo: f64,
    ci95_hi: f64,
}

struct Scratch {
    aabb: [f32; 6],
    nrm: Vec<[f32; 3]>,
    tb: Vec<[f32; 6]>,
    tan: Vec<[f32; 4]>,
}

fn paired_bench<FA: FnMut(&mut Scratch), FB: FnMut(&mut Scratch)>(
    blocks: usize,
    inner: usize,
    s: &mut Scratch,
    mut fa: FA,
    mut fb: FB,
) -> PairedStats {
    for _ in 0..5 {
        fa(s);
        fb(s);
    }
    let mut ta = Vec::with_capacity(blocks);
    let mut tb = Vec::with_capacity(blocks);
    let mut logs = Vec::with_capacity(blocks);
    let mut rng: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..blocks {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let flip = (rng >> 63) != 0;
        let (da, db) = if !flip {
            let t0 = Instant::now();
            for _ in 0..inner { fa(s); }
            let d0 = t0.elapsed().as_secs_f64() * 1e6 / inner as f64;
            let t1 = Instant::now();
            for _ in 0..inner { fb(s); }
            let d1 = t1.elapsed().as_secs_f64() * 1e6 / inner as f64;
            (d0, d1)
        } else {
            let t1 = Instant::now();
            for _ in 0..inner { fb(s); }
            let d1 = t1.elapsed().as_secs_f64() * 1e6 / inner as f64;
            let t0 = Instant::now();
            for _ in 0..inner { fa(s); }
            let d0 = t0.elapsed().as_secs_f64() * 1e6 / inner as f64;
            (d0, d1)
        };
        ta.push(da);
        tb.push(db);
        logs.push((da / db).ln());
    }
    ta.sort_by(|a, b| a.total_cmp(b));
    tb.sort_by(|a, b| a.total_cmp(b));
    let n = logs.len() as f64;
    let mean = logs.iter().sum::<f64>() / n;
    let var = logs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    let se = (var / n).sqrt();
    let t_crit = 2.0227;
    PairedStats {
        median_a_us: ta[blocks / 2],
        median_b_us: tb[blocks / 2],
        geom_speedup: mean.exp(),
        ci95_lo: (mean - t_crit * se).exp(),
        ci95_hi: (mean + t_crit * se).exp(),
    }
}

fn fmt_speed(s: f64) -> String {
    if s >= 1.0 {
        format!("{s:.2}x faster")
    } else {
        format!("{:.2}x slower", 1.0 / s)
    }
}

fn run_bench_gate(zk: &ZeroKernels) {
    let mesh = build_mesh_fixture(256);
    let nv = mesh.positions.len();
    let ni = mesh.indices.len();
    let mut s = Scratch {
        aabb: [0.0f32; 6],
        nrm: vec![[0.0f32; 3]; nv],
        tb: vec![[0.0f32; 6]; nv],
        tan: vec![[0.0f32; 4]; nv],
    };

    let blocks = 40;
    println!(
        "BENCH CONFIG: arch={} grid=256x256 (nv={nv}, tris={}, indices={ni}) blocks={blocks} zero_catalog_bytes={}",
        env::consts::ARCH,
        ni / 3,
        zk.total_bytes
    );

    let run_zero_step = |s: &mut Scratch| {
        if zk.aabb.is_some() {
            std::hint::black_box(zk.run_aabb(&mesh.positions, &mut s.aabb));
        } else {
            std::hint::black_box(bevy_rust_aabb(&mesh.positions, &mut s.aabb));
        }
        if zk.normals.is_some() {
            std::hint::black_box(zk.run_normals(&mesh.positions, &mesh.indices, &mut s.nrm));
        } else {
            std::hint::black_box(bevy_rust_smooth_normals(&mesh.positions, &mesh.indices, &mut s.nrm).unwrap());
        }
        if zk.has_tangents() {
            std::hint::black_box(zk.run_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan));
        } else {
            std::hint::black_box(
                bevy_rust_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan).unwrap(),
            );
        }
    };

    let aa = paired_bench(blocks, 4, &mut s, |s| run_zero_step(s), |s| run_zero_step(s));
    let aa_pass = aa.ci95_lo <= 1.0 && aa.ci95_hi >= 1.0 && aa.ci95_lo >= 0.97 && aa.ci95_hi <= 1.03;
    println!(
        "A/A CALIBRATION: medA={:.1} us medB={:.1} us geom={:.4}x CI95=[{:.4}, {:.4}] -> {}",
        aa.median_a_us, aa.median_b_us, aa.geom_speedup, aa.ci95_lo, aa.ci95_hi,
        if aa_pass { "PASS" } else { "NOISY" }
    );

    let report = |name: &str, vs_rust: &PairedStats, vs_c: &PairedStats| {
        let (fast_label, fastest) = if vs_rust.median_a_us <= vs_c.median_a_us {
            ("Bevy Rust", vs_rust)
        } else {
            ("clang -O3 C", vs_c)
        };
        let gate = if aa_pass && fastest.ci95_lo >= 1.01 { "GATE PASS" } else { "GATE FAIL" };
        println!(
            "  {name:18} | zero={:7.1} us | rust={:7.1} us ({:>12}, CI95 [{:.2}, {:.2}]) | c_O3={:7.1} us ({:>12}, CI95 [{:.2}, {:.2}]) | fastest={fast_label:11} -> {gate}",
            fastest.median_b_us,
            vs_rust.median_a_us, fmt_speed(vs_rust.geom_speedup), vs_rust.ci95_lo, vs_rust.ci95_hi,
            vs_c.median_a_us, fmt_speed(vs_c.geom_speedup), vs_c.ci95_lo, vs_c.ci95_hi,
        );
    };

    if zk.aabb.is_some() {
        let aabb_r = paired_bench(
            blocks,
            20,
            &mut s,
            |s| { std::hint::black_box(bevy_rust_aabb(&mesh.positions, &mut s.aabb)); },
            |s| { std::hint::black_box(zk.run_aabb(&mesh.positions, &mut s.aabb)); },
        );
        let aabb_c = paired_bench(
            blocks,
            20,
            &mut s,
            |s| unsafe { std::hint::black_box(c_mesh_aabb(mesh.positions.as_ptr() as *const f32, nv as u32, s.aabb.as_mut_ptr())); },
            |s| { std::hint::black_box(zk.run_aabb(&mesh.positions, &mut s.aabb)); },
        );
        report("mesh_aabb", &aabb_r, &aabb_c);
    }

    if zk.normals.is_some() {
        let nrm_r = paired_bench(
            blocks,
            6,
            &mut s,
            |s| { std::hint::black_box(bevy_rust_smooth_normals(&mesh.positions, &mesh.indices, &mut s.nrm).unwrap()); },
            |s| { std::hint::black_box(zk.run_normals(&mesh.positions, &mesh.indices, &mut s.nrm)); },
        );
        let nrm_c = paired_bench(
            blocks,
            6,
            &mut s,
            |s| unsafe {
                std::hint::black_box(c_mesh_smooth_normals(
                    mesh.positions.as_ptr() as *const f32,
                    mesh.indices.as_ptr(),
                    s.nrm.as_mut_ptr() as *mut f32,
                    nv as u32,
                    ni as u32,
                ));
            },
            |s| { std::hint::black_box(zk.run_normals(&mesh.positions, &mesh.indices, &mut s.nrm)); },
        );
        report("mesh_normals", &nrm_r, &nrm_c);
    }

    bevy_rust_smooth_normals(&mesh.positions, &mesh.indices, &mut s.nrm).unwrap();

    if zk.has_tangents() {
        let tan_r = paired_bench(
            blocks,
            4,
            &mut s,
            |s| {
                std::hint::black_box(
                    bevy_rust_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan).unwrap(),
                );
            },
            |s| {
                std::hint::black_box(zk.run_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan));
            },
        );
        let tan_c = paired_bench(
            blocks,
            4,
            &mut s,
            |s| unsafe {
                std::hint::black_box(c_mesh_tangents_accum(
                    mesh.positions.as_ptr() as *const f32,
                    mesh.uvs.as_ptr() as *const f32,
                    mesh.indices.as_ptr(),
                    s.tb.as_mut_ptr() as *mut f32,
                    nv as u32,
                    ni as u32,
                ));
                std::hint::black_box(c_mesh_tangents_ortho(
                    s.nrm.as_ptr() as *const f32,
                    s.tb.as_ptr() as *const f32,
                    s.tan.as_mut_ptr() as *mut f32,
                    nv as u32,
                ));
            },
            |s| {
                std::hint::black_box(zk.run_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan));
            },
        );
        report("mesh_tangents", &tan_r, &tan_c);
    }

    if zk.loaded_count > 0 {
        let pipe_r = paired_bench(
            blocks,
            4,
            &mut s,
            |s| {
                std::hint::black_box(bevy_rust_aabb(&mesh.positions, &mut s.aabb));
                std::hint::black_box(bevy_rust_smooth_normals(&mesh.positions, &mesh.indices, &mut s.nrm).unwrap());
                std::hint::black_box(
                    bevy_rust_tangents(&mesh.positions, &s.nrm, &mesh.uvs, &mesh.indices, &mut s.tb, &mut s.tan).unwrap(),
                );
            },
            |s| run_zero_step(s),
        );
        let pipe_c = paired_bench(
            blocks,
            4,
            &mut s,
            |s| unsafe {
                std::hint::black_box(c_mesh_aabb(mesh.positions.as_ptr() as *const f32, nv as u32, s.aabb.as_mut_ptr()));
                std::hint::black_box(c_mesh_smooth_normals(
                    mesh.positions.as_ptr() as *const f32,
                    mesh.indices.as_ptr(),
                    s.nrm.as_mut_ptr() as *mut f32,
                    nv as u32,
                    ni as u32,
                ));
                std::hint::black_box(c_mesh_tangents_accum(
                    mesh.positions.as_ptr() as *const f32,
                    mesh.uvs.as_ptr() as *const f32,
                    mesh.indices.as_ptr(),
                    s.tb.as_mut_ptr() as *mut f32,
                    nv as u32,
                    ni as u32,
                ));
                std::hint::black_box(c_mesh_tangents_ortho(
                    s.nrm.as_ptr() as *const f32,
                    s.tb.as_ptr() as *const f32,
                    s.tan.as_mut_ptr() as *mut f32,
                    nv as u32,
                ));
            },
            |s| run_zero_step(s),
        );
        report("bevy_load_pipeline", &pipe_r, &pipe_c);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let root = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap());
    let run_safety = args.iter().any(|a| a == "--safety") || !args.iter().any(|a| a == "--bench");
    let run_bench = args.iter().any(|a| a == "--bench");

    let zk = ZeroKernels::load(&root).expect("failed to load verified zerolang catalog kernels");
    if run_safety {
        if let Err(e) = run_safety_suite(&zk) {
            eprintln!("SAFETY FAIL: {e}");
            std::process::exit(1);
        }
    }
    if run_bench {
        run_bench_gate(&zk);
    }
}
