// ocean.wgsl — minimal 136-line WebGPU draw pass for examples/ocean-wasm/ocean.hex
// Wasm runs 2-cascade 256x256 SIMD FFT wave sim, 32x32 block bounds, and bakes static Cloud, Capillary, and Foam LUTs.
struct U { wh: vec4<f32>, cam: vec4<f32>, bnd: vec4<f32>, haze: vec4<f32> };
@group(0) @binding(0) var<uniform> u: U;
@group(0) @binding(1) var samp: sampler;
@group(0) @binding(2) var tHD0: texture_2d<f32>;
@group(0) @binding(3) var tSL0: texture_2d<f32>;
@group(0) @binding(4) var tHD1: texture_2d<f32>;
@group(0) @binding(5) var tSL1: texture_2d<f32>;
@group(0) @binding(6) var tLUT: texture_2d<f32>;
@group(0) @binding(7) var tCap: texture_2d<f32>;
@group(0) @binding(8) var<storage, read> bMax: array<f32>;
@group(0) @binding(9) var<storage, read> bMin: array<f32>;

const S0 = 1.0 / 180.0;
const S1 = 1.0 / 23.0;
const SUN = vec3<f32>(0.24, 0.182, 0.9535);
const ZEN = vec3<f32>(0.012, 0.1101953, 0.42);
const HOR = vec3<f32>(0.20, 0.3595313, 0.5404688);
const MIE = vec3<f32>(0.50, 0.34375, 0.140625);
const SCOL = vec3<f32>(34.0, 28.0, 20.0);
const FCOL = vec3<f32>(0.92, 0.95, 0.97);

@vertex fn vs_main(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
  return vec4<f32>(f32((i & 1u) << 2u) - 1.0, f32((i & 2u) << 1u) - 1.0, 0.0, 1.0);
}

fn s2(t: texture_2d<f32>, p: vec2<f32>, sc: f32) -> vec4<f32> {
  return textureSampleLevel(t, samp, p * sc + (0.5 / 256.0), 0.0);
}

fn ocean(p: vec2<f32>) -> vec4<f32> {
  let d = s2(tHD0, p, S0) + s2(tHD1, p, S1);
  let q = p - d.yz;
  let c0 = s2(tHD0, q, S0);
  let c1 = s2(tHD1, q, S1);
  return vec4<f32>(q, c0.x + c1.x, c0.w * 0.65 + c1.w * 0.85125 - 0.20);
}

fn sky(d: vec3<f32>) -> vec3<f32> {
  var c = mix(ZEN, HOR, exp(max(d.y, 0.0) * -3.4));
  let cs = max(dot(d, SUN), 0.0);
  let c2 = cs * cs; let c4 = c2 * c2; let c8 = c4 * c4;
  let c16 = c8 * c8; let c32 = c16 * c16;
  c += MIE * (c8 + 2.0 * c32 * c32);
  let s = 1.0 - cs;
  if (s <= 0.02) { c += SCOL * (0.30 * exp(-850.0 * s) + 0.85 * exp(-7500.0 * s)); }
  if (d.y > 0.03) {
    let dn = d.y + 0.14;
    let uv = clamp(vec2<f32>((d.x / dn * 0.5 + 3.2) / 6.4, (d.z / dn * 1.2 + 7.2) / 14.4), vec2<f32>(0.5 / 256.0), vec2<f32>(255.5 / 256.0));
    let cf = textureSampleLevel(tLUT, samp, uv, 0.0).r;
    c = mix(c, FCOL, clamp((cf - 0.4592187) * 3.0, 0.0, 1.0) * clamp(d.y * 3.0, 0.0, 1.0) * 0.5);
  }
  return c;
}

@fragment fn fs_main(@builtin(position) fp: vec4<f32>) -> @location(0) vec4<f32> {
  let aspect = u.wh.x / u.wh.y;
  let ref_d = select(u.wh.y, u.wh.x * pow(u.wh.y / u.wh.x, 0.42), u.wh.x < u.wh.y);
  let px = (floor(fp.x) - 0.5 * u.wh.x) / ref_d;
  let py = (0.5 * u.wh.y - floor(fp.y)) / ref_d;
  var D0 = vec3<f32>(px, py * u.cam.z + u.cam.w * u.cam.y, u.cam.w * u.cam.z - py * u.cam.y);
  if (aspect < 1.0) {
    let yaw = (1.0 - max(aspect, 0.42)) * 0.16;
    let cyw = cos(yaw); let syw = sin(yaw);
    D0 = vec3<f32>(D0.x * cyw + D0.z * syw, D0.y, -D0.x * syw + D0.z * cyw);
  }
  let D = normalize(D0);
  let V = -D;
  let cy = u.cam.x;
  var col: vec3<f32>;
  if (D.y > 0.03 || (D.y >= 0.0 && cy > u.bnd.x)) {
    col = sky(D);
  } else {
    var tl = 0.0; var th = 0.25; var hit = false;
    if (-D.y > 0.03) { th = max(0.25, (cy - 5.5) / -D.y); tl = th; }
    for (var i = 0; i < 400; i++) {
      if (th >= 3600.0) { break; }
      let ry = th * D.y + cy;
      if (ry <= u.bnd.x) {
        if (ry < u.bnd.y) { hit = true; break; }
        let p = th * D.xz;
        let bi = (((u32(i32(p.y * (256.0 * S0) + 65536.0)) >> 3u) & 31u) << 5u) | ((u32(i32(p.x * (256.0 * S0) + 65536.0)) >> 3u) & 31u);
        if (ry <= bMax[bi]) {
          if (ry < bMin[bi] || ry <= ocean(p).z) { hit = true; break; }
        }
      }
      tl = th; th += th * 0.016 + 0.14;
    }
    if (!hit && D.y >= 0.0) {
      col = sky(D);
    } else {
      var hv: vec4<f32>;
      if (!hit) { th = min(cy / -D.y, 3600.0); hv = ocean(th * D.xz); }
      else {
        for (var b = 0; b < 7; b++) {
          let tm = (tl + th) * 0.5;
          hv = ocean(tm * D.xz);
          if (tm * D.y + cy > hv.z) { tl = tm; } else { th = tm; }
        }
      }
      let q = hv.xy;
      let s0 = s2(tSL0, q, S0).xy;
      let s1 = s2(tSL1, q, S1).xy;
      let att = exp(-th * 0.0025);
      var N = vec3<f32>(s0.x + s1.x * att, 1.0, s0.y + s1.y * att);
      if (th < 80.0) {
        let e1 = exp(-th * 0.028);
        let sh = u.wh.w;
        let c1 = textureSampleLevel(tCap, samp, (q * 4.6 + vec2<f32>(sh, sh)) * (1.0 / 16.0) + (0.5 / 128.0), 0.0).xy;
        let c2 = textureSampleLevel(tCap, samp, (q * 13.0 + vec2<f32>(-sh, sh)) * (1.0 / 16.0) + (0.5 / 128.0), 0.0).zw;
        N.x += c1.x * (e1 * 0.45) + c2.x * (e1 * e1 * 0.42);
        N.z += c1.y * (e1 * 0.45) + c2.y * (e1 * e1 * 0.42);
      }
      N = normalize(N);
      let nv = max(dot(N, V), 0.0018);
      let omt = 1.0 - nv; let omt2 = omt * omt;
      let F = 0.0204 + 0.9796 * omt2 * omt2 * omt;
      let nl = max(dot(N, SUN), 0.0);
      var R = 2.0 * nv * N - V;
      let occ = max(clamp(R.y * 3.0 + 0.35, 0.0, 1.0), 0.35);
      R.y = max(R.y, 0.0018);
      col = sky(normalize(R)) * (occ * F);
      let cr = clamp((hv.z + 0.5) * 0.30, 0.0, 1.0);
      let vd = max(-dot(normalize(N * 0.45 + SUN), V), 0.0);
      let sss = (vd * vd * vd * 1.8 + nl * 0.08) * (cr * cr * cr);
      col += (vec3<f32>(0.006, 0.155, 0.165) * sss + vec3<f32>(0.0018, 0.016, 0.038) * (nl * 0.65 + 0.35)) * (1.0 - F);
      let hz = 1.0 - exp(-th * 0.0018);
      let rgh = 0.010 + hz * 0.036; let a2 = rgh * rgh;
      let nh = max(dot(N, normalize(SUN + V)), 0.0);
      let dg = (a2 - 1.0) * nh * nh + 1.0;
      let Dg = (a2 * 0.3183099) / (dg * dg);
      let gl = sqrt(nl * nl * (1.0 - a2) + a2) + nl;
      let gv = sqrt(nv * nv * (1.0 - a2) + a2) + nv;
      col += SCOL * ((Dg / (gl * gv)) * nl * F);
      let fb = clamp((0.85125 - hv.w) * 1.9, 0.0, 1.0);
      if (fb > 0.03) {
        let flo = textureSampleLevel(tLUT, samp, q * (2.15 / 16.0), 0.0).g;
        let fhi = textureSampleLevel(tLUT, samp, (q * 9.0 + vec2<f32>(3.0, 1.75)) * (1.0 / 16.0), 0.0).g;
        let lc = 1.0 - abs(2.0 * fhi - 1.0);
        let dn = clamp((0.45 * flo + 0.60 * fhi * lc + 1.35 * fb - 0.625) * 2.25, 0.0, 1.0) * (0.25 + 0.75 * lc) * exp(-th * 0.0012);
        let lit = (SCOL * (nl * 0.042) + HOR * 0.90 + vec3<f32>(0.18, 0.22, 0.26)) * (0.6875 + 0.3125 * fhi);
        col = mix(col, mix(vec3<f32>(0.5625, 0.78125, 0.8125), FCOL, dn) * lit, dn);
      }
      let hcs = max(dot(normalize(vec3<f32>(D.x, 0.0018, D.z)), SUN), 0.0);
      let hc2 = hcs * hcs; let hc4 = hc2 * hc2; let hc8 = hc4 * hc4; let hc16 = hc8 * hc8; let hc32 = hc16 * hc16;
      col = mix(col, u.haze.xyz + MIE * (hc8 + 2.0 * hc32 * hc32), hz);
    }
  }
  let x = col * 1.1;
  let c = clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), vec3<f32>(0.0), vec3<f32>(1.0));
  return vec4<f32>(1.138 * sqrt(c) - 0.138 * c, 1.0);
}
