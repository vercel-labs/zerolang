// fireworks.wgsl: the draw passes for fireworks.wasm.
// Wasm simulates stars, burst lights, smoke drift, skyline and sound. This file only turns them into pixels.
struct U { a: vec4<f32>, b: vec4<f32>, c: vec4<f32>, d: vec4<f32> };
struct L { p: vec4<f32>, q: vec4<f32> };
struct Seg { p: vec4<f32>, c: vec4<f32> };
// The view, set by index.html. a: canvas size, scene pixels for each canvas pixel, frames to add to the clock. b: where the 2240-pixel square starts in
// the scene, scene size. c: where the 1080 square starts in the trails, trail texels for each unit, how far the wind has pushed old smoke. d: trails size,
// 1 when the city lights shimmer, how much smoke is left.
struct V { a: vec4<f32>, b: vec4<f32>, c: vec4<f32>, d: vec4<f32> };
@group(0) @binding(0) var<uniform> u: U;
@group(0) @binding(1) var<uniform> lights: array<L, 16>;
@group(0) @binding(2) var<storage, read> segs: array<Seg>;
@group(0) @binding(3) var<storage, read> dots: array<Seg>;
@group(0) @binding(4) var noise: texture_3d<f32>;
@group(0) @binding(5) var grid: texture_2d<f32>;
@group(0) @binding(6) var layers: texture_2d<f32>;
@group(0) @binding(7) var drift: texture_2d<f32>;
@group(0) @binding(8) var strip: texture_2d<f32>;
@group(0) @binding(9) var<uniform> view: V;
@group(1) @binding(0) var tA: texture_2d<f32>;
@group(1) @binding(1) var tB: texture_2d<f32>;
@group(1) @binding(2) var<storage, read> bA: array<vec4<f32>>;
@group(1) @binding(3) var<storage, read> bB: array<vec4<f32>>;
@group(2) @binding(0) var<storage, read_write> line: array<vec4<f32>>;
@group(2) @binding(1) var<uniform> iir: vec4<f32>;
@group(2) @binding(2) var soften: sampler;
@group(2) @binding(3) var mirror: texture_2d<f32>;

// True only at 1080x1080, where the picture is the square pixel for pixel. The view is then all constants, so the compiler rounds as if it were not there.
override SQUARE: bool = false;
fn origin() -> vec2<f32> { if (SQUARE) { return vec2<f32>(0.0); } return view.b.xy; }
fn extent() -> vec2<f32> { if (SQUARE) { return vec2<f32>(2240.0, 1800.0); } return view.b.zw; }
fn trail() -> vec3<f32> { if (SQUARE) { return vec3<f32>(0.0, 0.0, 1.0); } return view.c.xyz; }
fn trails() -> vec2<f32> { if (SQUARE) { return vec2<f32>(1080.0, 820.0); } return view.d.xy; }

const TINT = vec3<f32>(0.0032, 0.0043, 0.0055);
const BASE = vec3<f32>(0.75, 0.80, 0.88);

@vertex fn vs(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  return vec4<f32>(f32((i & 1u) << 2u) - 1.0, f32((i & 2u) << 1u) - 1.0, 0.0, 1.0);
}
fn at(x: f32, y: f32, w: f32, h: f32) -> vec4<f32> {
  return vec4<f32>((x + 0.5) / w * 2.0 - 1.0, 1.0 - (y + 0.5) / h * 2.0, 0.0, 1.0);
}
// The clock runs on through the shows and the quiet between them, so the water never jumps.
fn tick() -> i32 { return bitcast<i32>(u.c.w) + i32(view.a.w); }
fn frame() -> f32 { return f32(tick()); }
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
  var g = max(y, 0.0) / 1792.0; g = g * g; g = g * g;
  return vec3<f32>(0.001, 0.001, 0.0016) + vec3<f32>(0.0042, 0.0032, 0.0034) * g;
}

// The smoke is simulated only inside the square. Where the view goes past an edge, the smoke thins out before it gets there.
// After a show the wind takes what is left.
fn reach(p: vec2<f32>) -> f32 {
  var r = view.d.w;
  if (view.c.w > 0.0) { r *= mix(1.0, smoothstep(0.0, 110.0, 559.0 - p.x - view.c.w * 1.084), min(view.c.w * 0.05, 1.0)); }
  if (SQUARE) { return r; }
  if (origin().x > 0.0) { r *= smoothstep(4.0, 110.0, min(p.x, 559.0 - p.x)); }
  if (origin().y > 0.0) { r *= smoothstep(6.0, 110.0, p.y); }
  return r;
}

// --- spark trails: fade the old light, then add 24 steps of a 2x2 brush for every star, or 12 of a soft 3x3 one in double-size trails
@fragment fn fs_black() -> @location(0) vec4<f32> { return vec4<f32>(0.0); }
struct P { @builtin(position) p: vec4<f32>, @location(0) @interpolate(flat) c: vec4<f32> };
@vertex fn vs_seg(@builtin(vertex_index) v: u32, @builtin(instance_index) i: u32) -> P {
  let s = segs[i];
  var x = s.p.x; var y = s.p.y; var c = s.c.rgb;
  var o: P;
  o.p = vec4<f32>(2.0, 2.0, 0.0, 1.0);
  if (SQUARE && (i32(x) < 3 || i32(x) > 1075 || i32(y) < 3)) { return o; }
  let big = trail().z > 1.5; let size = trails();
  for (var k = select(v >> 2u, v / 9u * 2u, big); k > 0u; k--) { x += s.p.z; y += s.p.w; c *= 0.99609375; }
  if (big) {
    let t = vec2<f32>(x + trail().x, y + trail().y) * 2.0; let c3 = floor(t + 0.5) + vec2<f32>(f32(v % 3u), f32(v / 3u % 3u)) - 1.0;
    if (y < 816.0) { o.p = at(c3.x, c3.y, size.x, size.y); }
    // Weighted by the distance to the true position, so the line has no steps. The same light as the 2x2 brush.
    let d = c3 - t; o.c = vec4<f32>(c * (8.2 * exp(dot(d, d) * -0.889)), 0.0);
    return o;
  }
  let q = v & 3u; let e = trail().xy;
  if (x > -1.0 - e.x && y > -1.0 - e.y && x < 1075.0 + e.x && y < 816.0) {
    let xi = i32(x + e.x); let yi = i32(y + e.y);
    o.p = at(f32(xi + i32(q & 1u)), f32(yi + i32(q >> 1u)), size.x, size.y);
  }
  o.c = vec4<f32>(select(c * 0.75, c, q == 0u), 0.0);
  return o;
}
@fragment fn fs_flat(i: P) -> @location(0) vec4<f32> { return i.c; }

// --- thin haze and star streaks, 560x448
@fragment fn fs_haze(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy) - origin() * 0.25;
  let w = reach(p);
  if (w <= 0.0) { return vec4<f32>(0.0, 0.0, 0.0, 1.0); }
  let t = frame() * 0.0035;
  var sx = p.x * 1.8448 + 23.456; let sy = p.y * 1.8448 - 18.448;
  if (view.c.w > 0.0) { sx += view.c.w * 2.0; }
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
  var st = bil(layers, clamp(sx * 0.5, 0.0, 538.0), clamp(sy * 0.5, 0.0, 430.0));
  var d = bil(grid, clamp(gx, 0.0, 254.0), clamp(gy, 0.0, 254.0)).x;
  if (w < 1.0) { st *= w; d *= w; }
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
  let p = floor(fp.xy) - origin() * 0.25; let t = frame(); let w = reach(p);
  if (w <= 0.0) { return vec4<f32>(0.0); }
  var q = vec4<f32>((t * 0.1735 + p.x) * 0.013, (t * 0.033 + p.y) * 0.013, t * 0.004, t * 0.004);
  var n = 0.0; var a = 1.0;
  for (var i = 0; i < 4; i++) { let v = tri(q.xyz) - 0.5; n += v.w * a; a *= 0.5; q = q * 2.17 + v; }
  var sx = p.x * 0.9224 + 11.728 + n * 60.0; let sy = p.y * 0.9224 - 9.224 - n * 60.0;
  if (view.c.w > 0.0) { sx += view.c.w; }
  var ox = 16.0; var oy = 7.0; var d = 0.0;
  for (var i = 0; i < 4; i++) {
    d += bil(drift, clamp(sx + ox, 0.0, 538.0), clamp(sy + oy, 12.0, 430.0)).x;
    let o = -oy; oy = ox; ox = o;
  }
  if (w < 1.0) { d *= w; }
  return vec4<f32>(max(d * 0.26 * (1.0 + n * 2.6) - 0.1, 0.0));
}

// --- light the cloud: each lump is shaded by the smoke between it and the burst (tA haze, tB density)
@fragment fn fs_lit(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let c = vec2<i32>(fp.xy); let p = vec2<f32>(c) - origin() * 0.25; let size = vec2<i32>(textureDimensions(tB));
  let hz = textureLoad(tA, c, 0); let d = textureLoad(tB, c, 0).x;
  if (d <= 0.0) { return hz; }
  let sx = p.x * 1.8448 + 23.456; let sy = p.y * 1.8448 - 18.448;
  let op = d / (d + 1.0) * 0.62;
  var h = p.y * 0.0022 + 1.0;
  if (c.y + 10 < size.y) { h = h * (d * 1.3 + 1.0) / (textureLoad(tB, c + vec2<i32>(0, 10), 0).x * 1.3 + 1.0); }
  let e = u.c.x;
  var col = vec3<f32>(0.0068, 0.0078, 0.01) * h * e + vec3<f32>(0.0125, 0.009, 0.0062) * (h * ((p.y * p.y * 0.0000025 + 0.17) * (1.0 - e)));
  for (var i = 0; i < 16; i++) {
    let l = lights[i];
    if (l.q.z < 300.0) { continue; }
    let dx = l.p.x - sx; let dy = l.p.y - sy;
    let d2 = dy * dy + (dx * dx + 1.0);
    let k = 9.0 / sqrt(d2);
    var o = 0.0; var m = vec2<f32>(c);
    for (var j = 0; j < 4; j++) {
      m += vec2<f32>(dx, dy) * k;
      if (m.x <= -1.0 || m.y <= -1.0) { break; }
      let g = vec2<i32>(m);
      if (g.x >= size.x || g.y >= size.y) { break; }
      o += textureLoad(tB, g, 0).x;
    }
    o = o * 0.3 + 1.0;
    col += (vec3<f32>(l.p.w, l.q.x, l.q.y) + BASE) * (TINT * 0.8) * (l.q.z / ((d2 + 30000.0) * (o * o)));
  }
  return vec4<f32>(hz.rgb + col * op, hz.w - hz.w * op);
}

// --- sky, smoke and sparks, the 2240x1800 square and what the view shows around it (tA lit smoke, tB trails)
@fragment fn fs_scene(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy) - origin();
  var f = sky(p.y);
  if (p.y >= 1792.0) { return vec4<f32>(f, 0.0); }
  let s = bil(tA, min(p.x * 0.25 + origin().x * 0.25, extent().x * 0.25 - 2.0), min(p.y * 0.25 + origin().y * 0.25, origin().y * 0.25 + 446.0));
  f = f * s.w + s.rgb;
  let t = (vec2<f32>(p.x * 0.4612 + 23.456, p.y * 0.4612 - 18.448) + trail().xy) * trail().z;
  let v = bil(tB, clamp(t.x, 0.0, trails().x - 2.0), max(t.y, 0.0)).rgb;
  let w = min(min(v.x, v.y), v.z) * 0.9; let m = max(max(v.x, v.y), v.z);
  var g = 0.42 / (m * 0.5 + 1.0);
  g = g - g * (0.45 * (1.0 - s.w));
  return vec4<f32>(f + (v - w) * g, 0.0);
}
struct D { @builtin(position) p: vec4<f32>, @location(0) @interpolate(flat) c: vec4<f32>, @location(1) @interpolate(flat) o: vec2<f32> };
@vertex fn vs_dot(@builtin(vertex_index) v: u32, @builtin(instance_index) i: u32) -> D {
  let s = dots[i]; let q = vec2<f32>(f32((0x32u >> v) & 1u), f32((0x2cu >> v) & 1u));
  let b = trunc(s.p.xy - 3.0) - 0.5 + q * 8.0;
  var o: D; o.p = at(b.x + origin().x, b.y + origin().y, extent().x, extent().y); o.c = s.c; o.o = s.p.xy;
  if (SQUARE && (s.p.x < 10.0 || s.p.x > 2228.0 || s.p.y < 10.0)) { o.p = vec4<f32>(2.0, 2.0, 0.0, 1.0); }
  return o;
}
@fragment fn fs_dot(i: D) -> @location(0) vec4<f32> {
  let d = floor(i.p.xy) - origin() - i.o; let k = max(1.0 - (d.x * d.x + d.y * d.y) * (1.0 / 9.0), 0.0);
  return vec4<f32>(i.c.rgb * (k * k), 0.0);
}
@vertex fn vs_strip(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  return vec4<f32>(f32(i & 1u) * 2.0 - 1.0, 1.0 - (origin().y + 1584.0 + f32(i >> 1u) * 216.0) / (extent().y * 0.5), 0.0, 1.0);
}
// Past the ends of the painted skyline it runs on, mirrored.
@fragment fn fs_strip(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let c = vec2<i32>(fp.xy) - vec2<i32>(origin()); let x = (c.x + 4480) % 4480;
  let s = textureLoad(strip, vec2<i32>(select(x, 4479 - x, x >= 2240), c.y - 1584), 0);
  if (view.d.z <= 0.0) { return s; }
  // Far lights shimmer in the night air. Dark walls stay still.
  let air = tri(vec3<f32>(f32(c.x) * 0.09, f32(c.y) * 0.13, frame() * 0.013)).x - 0.5;
  return vec4<f32>(s.rgb * (1.0 + air * 1.5 * smoothstep(0.02, 0.3, max(max(s.r, s.g), s.b))), s.a);
}

// --- glow: quarter size, two smooth one-pole blurs (tA scene)
@compute @workgroup_size(8, 8) fn cs_small(@builtin(global_invocation_id) id: vec3<u32>) {
  let size = vec2<u32>(extent() * 0.25) + vec2<u32>(0u, 110u);
  if (id.x >= size.x || id.y >= size.y) { return; }
  var s = vec3<f32>(0.0);
  for (var y = 0u; y < 4u; y++) { for (var x = 0u; x < 4u; x++) {
    let c = id.xy * 4u + vec2<u32>(x, y);
    if (c.y < u32(extent().y)) { s += textureLoad(tA, c, 0).rgb; } else { s += sky(f32(c.y) - origin().y); }
  } }
  line[id.y * size.x + id.x] = vec4<f32>(min(s * 0.0625, vec3<f32>(30.0)), 0.0);
}
@compute @workgroup_size(16) fn cs_blur(@builtin(global_invocation_id) id: vec3<u32>) {
  let step = u32(iir.x); let base = id.x * u32(iir.y); let k = iir.z; let n = u32(iir.w);
  let size = vec2<u32>(extent() * 0.25) + vec2<u32>(0u, 110u);
  if (id.x >= select(size.x, size.y, step == 1u)) { return; }
  var a = vec4<f32>(0.0);
  for (var i = 0u; i < n; i++) { let v = line[base + i * step]; a = (a - v) * k + v; line[base + i * step] = a; }
  a = vec4<f32>(0.0);
  for (var i = n; i > 0u; i--) { let j = base + (i - 1u) * step; let v = line[j]; a = (a - v) * k + v; line[j] = a; }
}
fn soft(x: f32, y: f32) -> vec3<f32> {
  let cx = u32(x); let cy = u32(y); let f = vec2<f32>(x - f32(cx), y - f32(cy)); let w = u32(extent().x * 0.25); let i = cy * w + cx;
  return (mix4(mix4(bA[i], bA[i + 1u], f.x), mix4(bA[i + w], bA[i + w + 1u], f.x), f.y) * 0.1 + mix4(mix4(bB[i], bB[i + 1u], f.x), mix4(bB[i + w], bB[i + w + 1u], f.x), f.y) * 0.05).rgb;
}
@fragment fn fs_glow(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = floor(fp.xy); let c = textureLoad(tA, vec2<i32>(p), 0).rgb;
  if (p.y >= origin().y + 1792.0) { return vec4<f32>(c, 0.0); }
  return vec4<f32>(c + soft(min(p.x * 0.25, extent().x * 0.25 - 2.0), p.y * 0.25), 0.0);
}

// --- smaller and smaller copies of the scene with glow, for filtered reflections (tA the next larger one)
@fragment fn fs_half(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let c = vec2<i32>(fp.xy) * 2; let last = vec2<i32>(textureDimensions(tA)) - 1; let m = vec4<f32>(30.0);
  return (min(textureLoad(tA, min(c, last), 0), m) + min(textureLoad(tA, min(c + vec2<i32>(1, 0), last), 0), m)
    + min(textureLoad(tA, min(c + vec2<i32>(0, 1), last), 0), m) + min(textureLoad(tA, min(c + vec2<i32>(1, 1), last), 0), m)) * 0.25;
}

// --- to the canvas: the scene through a still camera, 2x2 supersample, and below it the water. Then grain, ACES and sRGB (tA scene with glow)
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
fn px(c: vec2<i32>) -> vec3<f32> { return textureLoad(tA, vec2<i32>(c.x, min(c.y, i32(origin().y) + 1791)), 0).rgb; }
fn tap(x: f32, y: f32) -> vec3<f32> {
  let c = vec2<i32>(i32(x), i32(y)); let f = vec2<f32>(x, y) - vec2<f32>(c);
  return mix(mix(px(c), px(c + vec2<i32>(1, 0)), f.x), mix(px(c + vec2<i32>(0, 1)), px(c + vec2<i32>(1, 1)), f.x), f.y);
}
fn finish(light: vec3<f32>, p: vec2<u32>, wide: u32) -> vec4<f32> {
  var c = light;
  let g = grain(p.y * wide + p.x + (u32(tick()) << 21u)) - 0.5;
  c = max(c * (g * 0.12 + 1.0) + g * 0.006, vec3<f32>(0.0));
  c = min(c * (c * 2.51 + 0.03) / (c * (c * 2.43 + 0.59) + 0.14), vec3<f32>(1.0));
  let a = sqrt(c); let b = sqrt(a);
  c = max(min(c * 12.92, vec3<f32>(0.0404)), a * 0.58512241 + b * 0.78314036 - sqrt(b) * 0.36826274);
  return vec4<f32>(floor(c * 255.0 + 0.5) / 255.0, 1.0);
}

@fragment fn fs_camera(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = vec2<u32>(fp.xy); var h = 1.0;
  var x = f32(p.x << 1u) + u.d.x; var y = f32(p.y << 1u) + u.d.y; var wide = 1080u;
  if (!SQUARE) {
    let q = (vec2<f32>(p) - view.a.xy * 0.5) * view.a.z + 1080.0 + u.d.xy + origin();
    x = q.x; y = q.y; h = view.a.z * 0.5; wide = u32(view.a.x);
  }
  var c: vec3<f32>;
  // On a dense screen a canvas pixel is about one scene pixel, so one sample is enough, and sharper.
  if (h < 0.8) { c = tap(x + h * 0.5, y + h * 0.5) * 4.0; } else { c = tap(x, y) + tap(x + h, y) + tap(x, y + h) + tap(x + h, y + h); }
  return finish(c, p, wide);
}

// Four moving slices of the noise for this frame, one above the other: two sizes of ripple, the far swells and the glints.
@fragment fn fs_tide(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let c = vec2<i32>(fp.xy); let t = frame() * 0.011666667;
  let z = array<f32, 4>(t, t * 2.17 + 1.0, frame() * 0.024, frame() * 0.05)[c.y / 128] + 4096.0; let f = fract(z);
  return mix(n3(c.x, c.y, i32(z)), n3(c.x, c.y, i32(z) + 1), f * f * (3.0 - 2.0 * f)) - 0.5;
}
// Water, drawn at the resolution of the canvas (tB the slices). The ripples are noise under a cubic B-spline: smooth everywhere, with no cells even right at the shore we stand on.
fn ripple(q: vec2<f32>, slice: i32) -> vec4<f32> {
  let p = q + 4096.0; let c = vec2<i32>(floor(p)); let f = p - floor(p); let g = 1.0 - f; let f2 = f * f; let f3 = f2 * f;
  let w = array<vec2<f32>, 4>(g * g * g / 6.0, (3.0 * f3 - 6.0 * f2 + 4.0) / 6.0, (-3.0 * f3 + 3.0 * f2 + 3.0 * f + 1.0) / 6.0, f3 / 6.0);
  var sum = vec4<f32>(0.0);
  for (var j = 0; j < 4; j++) { for (var i = 0; i < 4; i++) {
    let a = (c + vec2<i32>(i, j) - 1) & vec2<i32>(127);
    sum += textureLoad(tB, vec2<i32>(a.x, a.y + slice * 128), 0) * (w[i].x * w[j].y);
  } }
  return sum;
}
@fragment fn fs_water(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let p = vec2<u32>(fp.xy); let k = view.a.z; let at = (fp.xy - view.a.xy * 0.5) * k + 1080.0 + u.d.xy;
  let x = at.x; let d = max(at.y - 1792.0, 0.0) + 1.0; let far = 1.0 / (d + 20.0);
  let amp = d * 1.6 + 230.0;
  let q = vec2<f32>((x - 1120.0) * 9.4 * far, 15600.0 * far);
  // Toward the far shore the ripples get smaller than a pixel. There they become blur, and long low swells that keep their size on screen take over.
  let small = 15600.0 * far * far * k;
  let a = 1.0 - smoothstep(0.3, 1.1, small); let b = 1.0 - smoothstep(0.3, 1.1, small * 2.17);
  var s = vec4<f32>(0.0);
  if (a > 0.0) { s += ripple(q, 0) * a; }
  if (b > 0.0) { s += ripple(q * 2.17 + 1.0, 1) * (0.5 * b); }
  if (b < 1.0) { s += ripple(vec2<f32>((x - 1120.0) * 0.028 + 40.0, 105.0 * log(d + 200.0)), 2) * (0.9 * (1.0 - b)); }
  s *= 1.6;
  let blur = amp * (0.07 * (1.0 - a) + 0.035 * (1.0 - b)); let calm = 3.0 + d * 0.035;
  let size = vec2<f32>(textureDimensions(mirror)); let px = 1.0 / size;
  let sx = x + s.w * amp * 0.1 + origin().x; let y = vec3<f32>(1790.0 + origin().y - d * 1.9) - s.xyz * amp;
  var c = vec3<f32>(0.0);
  for (var i = 0; i < 3; i++) {
    let t = vec2<f32>(sx, min(y[i], origin().y + 1790.0));
    var gx = dpdx(t); var gy = dpdy(t);
    gx.x = max(abs(gx.x), calm) * select(-1.0, 1.0, gx.x >= 0.0);
    gy.y = -max(abs(gy.y), max(blur * 2.0, calm));
    c += textureSampleGrad(mirror, soften, t * px, gx * px, gy * px).rgb;
  }
  // Glints: where a small crest rises on a ripple, it catches one light. Only light that stands out from the glow around it counts, so they gather below lamps and sparks.
  let fine = 1.0 / max(1.0, k * 0.9);
  let tip = ripple(vec2<f32>((x - 1120.0) * 46.0 / (d + 380.0), 200.0 * log(d + 420.0)) * fine, 3);
  let crest = smoothstep(vec3<f32>(0.11), vec3<f32>(0.22), tip.xyz) * smoothstep(-0.15, 0.15, s.x);
  // Two look up into the sky, one at the lamps of the city, whose path of light fades toward us.
  let rows = vec3<f32>(1770.0 - d * 1.9 - amp * 0.1, 1770.0 - d * 1.9 + amp * 0.1, 1762.0);
  let gain = vec3<f32>(12.0, 12.0, 22.0 * exp(d * -0.006));
  for (var i = 0; i < 3; i++) {
    if (crest[i] <= 0.0) { continue; }
    let t = vec2<f32>(x, clamp(rows[i], 8.0 - origin().y, 1762.0)) + origin(); let tall = select(amp * 0.16, 44.0, i == 2);
    let light = textureSampleGrad(mirror, soften, t * px, vec2<f32>(12.0, 0.0) * px, vec2<f32>(0.0, tall) * px).rgb - textureSampleLevel(mirror, soften, t * px, 7.0).rgb * 0.8;
    c += min(max(light, vec3<f32>(0.0)) * gain[i], vec3<f32>(5.0)) * crest[i];
  }
  return finish((vec3<f32>(0.001, 0.0014, 0.0022) + c * 0.2) * 4.0, p, u32(view.a.x));
}
