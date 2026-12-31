// fireworks.wgsl: the draw passes for fireworks.wasm.
// Wasm simulates stars, burst lights, smoke drift, skyline and sound. This file only turns them into pixels.
struct U { a: vec4<f32>, b: vec4<f32>, c: vec4<f32>, d: vec4<f32> };
struct L { p: vec4<f32>, q: vec4<f32> };
struct Seg { p: vec4<f32>, c: vec4<f32> };
@group(0) @binding(0) var<uniform> u: U;
@group(0) @binding(1) var<uniform> lights: array<L, 16>;
@group(0) @binding(2) var<storage, read> segs: array<Seg>;
@group(0) @binding(3) var<storage, read> dots: array<Seg>;
@group(0) @binding(4) var noise: texture_3d<f32>;
@group(0) @binding(5) var grid: texture_2d<f32>;
@group(0) @binding(6) var layers: texture_2d<f32>;
@group(0) @binding(7) var drift: texture_2d<f32>;
@group(0) @binding(8) var strip: texture_2d<f32>;
@group(1) @binding(0) var tA: texture_2d<f32>;
@group(1) @binding(1) var tB: texture_2d<f32>;
@group(1) @binding(2) var<storage, read> bA: array<vec4<f32>>;
@group(1) @binding(3) var<storage, read> bB: array<vec4<f32>>;
@group(2) @binding(0) var<storage, read_write> line: array<vec4<f32>>;
@group(2) @binding(1) var<uniform> iir: vec4<f32>;

const TINT = vec3<f32>(0.0032, 0.0043, 0.0055);
const BASE = vec3<f32>(0.75, 0.80, 0.88);

@vertex fn vs(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  return vec4<f32>(f32((i & 1u) << 2u) - 1.0, f32((i & 2u) << 1u) - 1.0, 0.0, 1.0);
}
fn at(x: f32, y: f32, w: f32, h: f32) -> vec4<f32> {
  return vec4<f32>((x + 0.5) / w * 2.0 - 1.0, 1.0 - (y + 0.5) / h * 2.0, 0.0, 1.0);
}
fn frame() -> f32 { return f32(bitcast<i32>(u.c.w)); }
fn n3(x: i32, y: i32, z: i32) -> vec4<f32> { return textureLoad(noise, vec3<i32>(x & 127, y & 127, z & 63), 0); }
fn tri(q: vec3<f32>) -> vec4<f32> {
  let p = q + 4096.0;
  let c = vec3<i32>(p);
  var f = p - vec3<f32>(c);
  f = f * f * (3.0 - (f + f));
  let a = mix4(mix4(n3(c.x, c.y, c.z), n3(c.x + 1, c.y, c.z), f.x), mix4(n3(c.x, c.y + 1, c.z), n3(c.x + 1, c.y + 1, c.z), f.x), f.y);
  let b = mix4(mix4(n3(c.x, c.y, c.z + 1), n3(c.x + 1, c.y, c.z + 1), f.x), mix4(n3(c.x, c.y + 1, c.z + 1), n3(c.x + 1, c.y + 1, c.z + 1), f.x), f.y);
  return mix4(a, b, f.z);
}
fn mix4(a: vec4<f32>, b: vec4<f32>, t: f32) -> vec4<f32> { return fma(b - a, vec4<f32>(t), a); }
fn bil(t: texture_2d<f32>, x: f32, y: f32) -> vec4<f32> {
  let c = vec2<i32>(i32(x), i32(y));
  let f = vec2<f32>(x, y) - vec2<f32>(c);
  return mix4(mix4(textureLoad(t, c, 0), textureLoad(t, c + vec2<i32>(1, 0), 0), f.x), mix4(textureLoad(t, c + vec2<i32>(0, 1), 0), textureLoad(t, c + vec2<i32>(1, 1), 0), f.x), f.y);
}
fn sky(y: f32) -> vec3<f32> {
  var g = y / 1792.0; g = g * g; g = g * g;
  return vec3<f32>(0.001, 0.001, 0.0016) + vec3<f32>(0.0042, 0.0032, 0.0034) * g;
}

// --- spark trails: fade the old light, then add 24 steps of a 2x2 brush for every star
@fragment fn fs_black() -> @location(0) vec4<f32> { return vec4<f32>(0.0); }
struct P { @builtin(position) p: vec4<f32>, @location(0) @interpolate(flat) c: vec4<f32> };
@vertex fn vs_seg(@builtin(vertex_index) v: u32, @builtin(instance_index) i: u32) -> P {
  let s = segs[i];
  var x = s.p.x; var y = s.p.y; var c = s.c.rgb;
  for (var k = v >> 2u; k > 0u; k--) { x += s.p.z; y += s.p.w; c *= 0.99609375; }
  let q = v & 3u;
  let xi = i32(x); let yi = i32(y);
  var o: P;
  o.p = vec4<f32>(2.0, 2.0, 0.0, 1.0);
  if (x > -1.0 && y > -1.0 && xi < 1075 && yi < 816) { o.p = at(f32(xi + i32(q & 1u)), f32(yi + i32(q >> 1u)), 1080.0, 820.0); }
  o.c = vec4<f32>(select(c * 0.75, c, q == 0u), 0.0);
  return o;
}
@fragment fn fs_flat(i: P) -> @location(0) vec4<f32> { return i.c; }

// --- thin haze and star streaks, 560x448
@fragment fn fs_haze(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy);
  let t = frame() * 0.0035;
  let sx = p.x * 1.8448 + 23.456; let sy = p.y * 1.8448 - 18.448;
  var gx = sx * 0.234375; var gy = sy * 0.234375;
  var q = vec4<f32>(p.x * 0.022, p.y * 0.022, t, t);
  var v = tri(q.xyz) - 0.5;
  gx += v.x * 5.0; gy += v.y * 5.0;
  var n = abs(v.w);
  q = q * 2.17 + v; v = tri(q.xyz) - 0.5;
  gx += v.x * 2.5; gy += v.y * 2.5;
  n += abs(v.w) * 0.6;
  q = q * 2.17 + v; v = tri(q.xyz) - 0.5;
  n += abs(v.w) * 0.2; n += n;
  let st = bil(layers, clamp(sx * 0.5, 0.0, 538.0), clamp(sy * 0.5, 0.0, 430.0));
  var d = bil(grid, clamp(gx, 0.0, 254.0), clamp(gy, 0.0, 254.0)).x;
  let g = 1.0 - n * 0.48;
  d = max(d * g - 0.02, 0.0) * 0.032;
  d += st.w * g * 1.5;
  let a = d / (d + 1.0) * 0.55;
  if (a <= 0.0) { return vec4<f32>(0.0, 0.0, 0.0, 1.0); }
  var c = vec3<f32>(0.004, 0.0042, 0.0055) * u.c.x;
  for (var i = 0; i < 16; i++) {
    let l = lights[i];
    let dx = l.p.x - sx; let dy = l.p.y - sy;
    c += (vec3<f32>(l.p.w, l.q.x, l.q.y) + BASE) * TINT * (l.q.z / (dy * dy + dx * dx + 18000.0));
  }
  return vec4<f32>(c * a + st.rgb * (0.12 * u.c.x), 1.0 - a);
}

// --- billowed density of the smoke that has spread
@fragment fn fs_cloud(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy); let t = frame();
  var q = vec4<f32>((t * 0.1735 + p.x) * 0.013, (t * 0.033 + p.y) * 0.013, t * 0.004, t * 0.004);
  var n = 0.0; var a = 1.0;
  for (var i = 0; i < 4; i++) { let v = tri(q.xyz) - 0.5; n += v.w * a; a *= 0.5; q = q * 2.17 + v; }
  let sx = p.x * 0.9224 + 11.728 + n * 60.0; let sy = p.y * 0.9224 - 9.224 - n * 60.0;
  var ox = 16.0; var oy = 7.0; var d = 0.0;
  for (var i = 0; i < 4; i++) {
    d += bil(drift, clamp(sx + ox, 0.0, 538.0), clamp(sy + oy, 12.0, 430.0)).x;
    let o = -oy; oy = ox; ox = o;
  }
  return vec4<f32>(max(d * 0.26 * (1.0 + n * 2.6) - 0.1, 0.0));
}

// --- light the cloud: each lump is shaded by the smoke between it and the burst (tA haze, tB density)
@fragment fn fs_lit(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let c = vec2<i32>(fp.xy); let p = vec2<f32>(c);
  let hz = textureLoad(tA, c, 0); let d = textureLoad(tB, c, 0).x;
  if (d <= 0.0) { return hz; }
  let sx = p.x * 1.8448 + 23.456; let sy = p.y * 1.8448 - 18.448;
  let op = d / (d + 1.0) * 0.62;
  var h = p.y * 0.0022 + 1.0;
  if (c.y + 10 < 448) { h = h * (d * 1.3 + 1.0) / (textureLoad(tB, c + vec2<i32>(0, 10), 0).x * 1.3 + 1.0); }
  let e = u.c.x;
  var col = vec3<f32>(0.0068, 0.0078, 0.01) * h * e + vec3<f32>(0.0125, 0.009, 0.0062) * (h * ((p.y * p.y * 0.0000025 + 0.17) * (1.0 - e)));
  for (var i = 0; i < 16; i++) {
    let l = lights[i];
    if (l.q.z < 300.0) { continue; }
    let dx = l.p.x - sx; let dy = l.p.y - sy;
    let d2 = dy * dy + (dx * dx + 1.0);
    let k = 9.0 / sqrt(d2);
    var o = 0.0; var m = p;
    for (var j = 0; j < 4; j++) {
      m += vec2<f32>(dx, dy) * k;
      if (m.x <= -1.0 || m.y <= -1.0) { break; }
      let g = vec2<i32>(m);
      if (g.x >= 560 || g.y >= 448) { break; }
      o += textureLoad(tB, g, 0).x;
    }
    o = o * 0.3 + 1.0;
    col += (vec3<f32>(l.p.w, l.q.x, l.q.y) + BASE) * (TINT * 0.8) * (l.q.z / ((d2 + 30000.0) * (o * o)));
  }
  return vec4<f32>(hz.rgb + col * op, hz.w - hz.w * op);
}

// --- sky, smoke and sparks, 2240x1800 (tA lit smoke, tB trails)
@fragment fn fs_scene(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy);
  var f = sky(p.y);
  if (p.y >= 1792.0) { return vec4<f32>(f, 0.0); }
  let s = bil(tA, min(p.x * 0.25, 558.0), min(p.y * 0.25, 446.0));
  f = f * s.w + s.rgb;
  let v = bil(tB, min(p.x * 0.4612 + 23.456, 1078.0), max(p.y * 0.4612 - 18.448, 0.0)).rgb;
  let w = min(min(v.x, v.y), v.z) * 0.9; let m = max(max(v.x, v.y), v.z);
  var g = 0.42 / (m * 0.5 + 1.0);
  g = g - g * (0.45 * (1.0 - s.w));
  return vec4<f32>(f + (v - w) * g, 0.0);
}
struct D { @builtin(position) p: vec4<f32>, @location(0) @interpolate(flat) c: vec4<f32>, @location(1) @interpolate(flat) o: vec2<f32> };
@vertex fn vs_dot(@builtin(vertex_index) v: u32, @builtin(instance_index) i: u32) -> D {
  let s = dots[i]; let q = vec2<f32>(f32((0x32u >> v) & 1u), f32((0x2cu >> v) & 1u));
  let b = trunc(s.p.xy - 3.0) - 0.5 + q * 8.0;
  var o: D; o.p = at(b.x, b.y, 2240.0, 1800.0); o.c = s.c; o.o = s.p.xy; return o;
}
@fragment fn fs_dot(i: D) -> @location(0) vec4<f32> {
  let d = floor(i.p.xy) - i.o; let k = max(1.0 - (d.x * d.x + d.y * d.y) * (1.0 / 9.0), 0.0);
  return vec4<f32>(i.c.rgb * (k * k), 0.0);
}
@vertex fn vs_strip(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  return vec4<f32>(f32(i & 1u) * 2.0 - 1.0, 1.0 - (1584.0 + f32(i >> 1u) * 216.0) / 900.0, 0.0, 1.0);
}
@fragment fn fs_strip(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> { return textureLoad(strip, vec2<i32>(fp.xy) - vec2<i32>(0, 1584), 0); }

// --- glow: quarter size, two smooth one-pole blurs (tA scene)
@compute @workgroup_size(8, 8) fn cs_small(@builtin(global_invocation_id) id: vec3<u32>) {
  if (id.x >= 560u || id.y >= 560u) { return; }
  var s = vec3<f32>(0.0);
  for (var y = 0u; y < 4u; y++) { for (var x = 0u; x < 4u; x++) {
    let c = id.xy * 4u + vec2<u32>(x, y);
    if (c.y < 1800u) { s += textureLoad(tA, c, 0).rgb; } else { s += sky(f32(c.y)); }
  } }
  line[id.y * 560u + id.x] = vec4<f32>(min(s * 0.0625, vec3<f32>(30.0)), 0.0);
}
@compute @workgroup_size(16) fn cs_blur(@builtin(global_invocation_id) id: vec3<u32>) {
  let step = u32(iir.x); let base = id.x * u32(iir.y); let k = iir.z;
  if (id.x >= 560u) { return; }
  var a = vec4<f32>(0.0);
  for (var i = 0u; i < 560u; i++) { let v = line[base + i * step]; a = (a - v) * k + v; line[base + i * step] = a; }
  a = vec4<f32>(0.0);
  for (var i = 560u; i > 0u; i--) { let j = base + (i - 1u) * step; let v = line[j]; a = (a - v) * k + v; line[j] = a; }
}
fn soft(x: f32, y: f32) -> vec3<f32> {
  let cx = u32(x); let cy = u32(y); let f = vec2<f32>(x - f32(cx), y - f32(cy)); let i = cy * 560u + cx;
  return (mix4(mix4(bA[i], bA[i + 1u], f.x), mix4(bA[i + 560u], bA[i + 561u], f.x), f.y) * 0.1 + mix4(mix4(bB[i], bB[i + 1u], f.x), mix4(bB[i + 560u], bB[i + 561u], f.x), f.y) * 0.05).rgb;
}
@fragment fn fs_glow(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy); let c = textureLoad(tA, vec2<i32>(p), 0).rgb;
  if (p.y >= 1792.0) { return vec4<f32>(c, 0.0); }
  return vec4<f32>(c + soft(min(p.x * 0.25, 558.0), p.y * 0.25), 0.0);
}

// --- water: the scene mirrored in moving slopes, 2240x448 (tA scene with glow)
@fragment fn fs_water(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let x = floor(fp.x); let d = floor(fp.y) + 1.0;
  let amp = d * 1.6 + 230.0; let base = d * 1.9;
  let q = vec3<f32>((x - 1120.0) * (9.4 / (d + 20.0)), 15600.0 / (d + 20.0), frame() * 0.011666667);
  let s = tri(q) + tri(q * 2.17 + 1.0) * 0.5 - 0.75;
  let sx = clamp(s.w * (amp * 0.1) + x, 10.0, 2228.0);
  let r = clamp(1790.0 - (s.xyz * amp + base), vec3<f32>(1.0), vec3<f32>(1790.0));
  let m = vec4<f32>(30.0);
  let a = min(bil(tA, sx, r.x), m) + min(bil(tA, sx, r.y), m) + min(bil(tA, sx, r.z), m);
  return vec4<f32>(vec3<f32>(0.001, 0.0014, 0.0022) + a.rgb * 0.2, 0.0);
}

// --- camera: 2x2 supersample, grain, ACES, sRGB (tA scene with glow, tB water)
fn mulhi(a: u32, b: u32) -> u32 {
  let al = a & 65535u; let ah = a >> 16u; let bl = b & 65535u; let bh = b >> 16u;
  let m = ah * bl + ((al * bl) >> 16u); let n = al * bh + (m & 65535u);
  return ah * bh + (m >> 16u) + (n >> 16u);
}
fn mul64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> { return vec2<u32>(a.x * b.x, mulhi(a.x, b.x) + a.x * b.y + a.y * b.x); }
fn shr64(a: vec2<u32>, n: u32) -> vec2<u32> { return vec2<u32>((a.x >> n) | (a.y << (32u - n)), a.y >> n); }
fn grain(k: u32) -> vec3<f32> {
  var z = vec2<u32>(k, 0u);
  z = mul64(z ^ shr64(z, 30u), vec2<u32>(0x1ce4e5b9u, 0xbf58476du));
  z = mul64(z ^ shr64(z, 27u), vec2<u32>(0x133111ebu, 0x94d049bbu));
  z = z ^ shr64(z, 31u);
  return bitcast<vec3<f32>>((vec3<u32>(z.x, z.y, z.x * 0x9e3779b1u) >> vec3<u32>(9u)) | vec3<u32>(0x3f800000u)) - 1.0;
}
fn px(c: vec2<i32>) -> vec3<f32> { if (c.y < 1792) { return textureLoad(tA, c, 0).rgb; } return textureLoad(tB, c - vec2<i32>(0, 1792), 0).rgb; }
fn tap(x: f32, y: f32) -> vec3<f32> {
  let c = vec2<i32>(i32(x), i32(y)); let f = vec2<f32>(x, y) - vec2<f32>(c);
  return mix(mix(px(c), px(c + vec2<i32>(1, 0)), f.x), mix(px(c + vec2<i32>(0, 1)), px(c + vec2<i32>(1, 1)), f.x), f.y);
}
@fragment fn fs_camera(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = vec2<u32>(fp.xy); let x = f32(p.x << 1u) + u.d.x; let y = f32(p.y << 1u) + u.d.y;
  var c = tap(x, y) + tap(x + 1.0, y) + tap(x, y + 1.0) + tap(x + 1.0, y + 1.0);
  let g = grain(p.y * 1080u + p.x + (bitcast<u32>(u.c.w) << 21u)) - 0.5;
  c = max(c * (g * 0.12 + 1.0) + g * 0.006, vec3<f32>(0.0));
  c = min(c * (c * 2.51 + 0.03) / (c * (c * 2.43 + 0.59) + 0.14), vec3<f32>(1.0));
  let a = sqrt(c); let b = sqrt(a);
  c = max(min(c * 12.92, vec3<f32>(0.0404)), a * 0.58512241 + b * 0.78314036 - sqrt(b) * 0.36826274);
  return vec4<f32>(floor(c * 255.0 + 0.5) / 255.0, 1.0);
}
