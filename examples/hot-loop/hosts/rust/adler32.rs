use std::env;
use std::fs;
use std::hint::black_box;
use std::ptr;
use std::time::Instant;

const MOD_ADLER: u32 = 65521;
const NMAX: usize = 5552;
const ZERO_LEAF_MAX_INPUT: usize = 4096;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: isize) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

type Adler32Fn = extern "C" fn(*const u8, usize) -> u32;

struct ZeroLeaf {
    ptr: *mut u8,
    mapped_len: usize,
    func: Option<Adler32Fn>,
}

fn host_has_avx2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

impl ZeroLeaf {
    fn load(path: &str) -> Result<Self, String> {
        if !host_has_avx2() {
            return Ok(Self { ptr: ptr::null_mut(), mapped_len: 0, func: None });
        }
        let code = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        if code.is_empty() || code.len() > 65536 {
            return Err(format!("unexpected leaf length: {}", code.len()));
        }
        let mapped_len = (code.len() + 4095) & !4095;
        let mem = unsafe {
            mmap(
                ptr::null_mut(),
                mapped_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mem as isize == -1 {
            return Err("mmap failed".to_string());
        }
        unsafe {
            ptr::copy_nonoverlapping(code.as_ptr(), mem, code.len());
            if mprotect(mem, mapped_len, PROT_READ | PROT_EXEC) != 0 {
                munmap(mem, mapped_len);
                return Err("mprotect failed".to_string());
            }
            let func: Adler32Fn = std::mem::transmute(mem);
            Ok(Self { ptr: mem, mapped_len, func: Some(func) })
        }
    }

    fn call(&self, data: &[u8]) -> u32 {
        match self.func {
            Some(f) => {
                if data.len() <= ZERO_LEAF_MAX_INPUT {
                    return f(data.as_ptr(), data.len());
                }
                let mut s1: u32 = 1;
                let mut s2: u32 = 0;
                for chunk in data.chunks(ZERO_LEAF_MAX_INPUT) {
                    let c = f(chunk.as_ptr(), chunk.len());
                    let c1 = c & 0xffff;
                    let c2 = c >> 16;
                    let sum2 = (s2 as u64)
                        + (c2 as u64)
                        + (chunk.len() as u64) * ((s1 as u64) + (MOD_ADLER as u64) - 1);
                    s1 = (((s1 as u64) + (c1 as u64) + (MOD_ADLER as u64) - 1)
                        % (MOD_ADLER as u64)) as u32;
                    s2 = (sum2 % (MOD_ADLER as u64)) as u32;
                }
                (s2 << 16) | s1
            }
            None => adler32_scalar(data),
        }
    }
}

impl Drop for ZeroLeaf {
    fn drop(&mut self) {
        if self.mapped_len > 0 && !self.ptr.is_null() {
            unsafe {
                munmap(self.ptr, self.mapped_len);
            }
        }
    }
}

fn adler32_scalar(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(NMAX) {
        for &b in chunk {
            s1 = s1.wrapping_add(b as u32);
            s2 = s2.wrapping_add(s1);
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn make_payload(size: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(size);
    let mut state: u64 = 0x9e3779b97f4a7c15;
    for _ in 0..size {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        buf.push((state >> 56) as u8);
    }
    buf
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} diff <leaf.bin> | bench <host|zero> <leaf.bin> <size> <iters>", args[0]);
        std::process::exit(2);
    }
    match args[1].as_str() {
        "diff" => {
            let leaf = ZeroLeaf::load(&args[2]).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
            let w_host = adler32_scalar(b"Wikipedia");
            let w_zero = leaf.call(b"Wikipedia");
            if w_host != 0x11e60398 || w_zero != 0x11e60398 {
                eprintln!("Wikipedia mismatch: host={w_host:#x} zero={w_zero:#x}");
                std::process::exit(1);
            }
            let sizes: &[usize] = &[
                0, 1, 9, 31, 32, 33, 63, 64, 65,
                4095, 4096, 4097, 5552, 5553, 65536, 1048576, 4194304,
            ];
            for &sz in sizes {
                let buf = make_payload(sz);
                let h = adler32_scalar(&buf);
                let z = leaf.call(&buf);
                if h != z {
                    eprintln!("mismatch at size={sz}: host={h:#x} zero={z:#x}");
                    std::process::exit(1);
                }
            }
            println!("ok {}", sizes.len() + 1);
        }
        "bench" if args.len() >= 6 => {
            let mode = args[2].as_str();
            let leaf = ZeroLeaf::load(&args[3]).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
            let size: usize = args[4].parse().expect("size");
            let iters: usize = args[5].parse().expect("iters");
            let payload = make_payload(size);

            let mut warm_acc: u32 = 0;
            for _ in 0..4 {
                let v = if mode == "zero" {
                    leaf.call(black_box(&payload))
                } else {
                    adler32_scalar(black_box(&payload))
                };
                warm_acc ^= black_box(v);
            }
            black_box(warm_acc);

            let t0 = Instant::now();
            let mut last: u32 = 0;
            for _ in 0..iters {
                last = if mode == "zero" {
                    black_box(leaf.call(black_box(&payload)))
                } else {
                    black_box(adler32_scalar(black_box(&payload)))
                };
            }
            let elapsed_ns = t0.elapsed().as_nanos();
            println!("{mode} {last} {elapsed_ns} {}", (size as u64) * (iters as u64));
        }
        _ => {
            eprintln!("invalid arguments");
            std::process::exit(2);
        }
    }
}
