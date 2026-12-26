#include <math.h>
#include <stdint.h>
#include <string.h>

#if defined(__x86_64__)
#include <immintrin.h>
#elif defined(__aarch64__)
#include <arm_neon.h>
#endif

uint32_t c_mesh_aabb(const float *pos, uint32_t n_verts, float *out6) {
    if (n_verts == 0) return 0;
#if defined(__x86_64__)
    __m128 mn = _mm_setr_ps(pos[0], pos[1], pos[2], 0.0f);
    __m128 mx = mn;
    for (uint32_t i = 1; i < n_verts; i++) {
        __m128 p = _mm_setr_ps(pos[3 * i], pos[3 * i + 1], pos[3 * i + 2], 0.0f);
        mn = _mm_min_ps(mn, p);
        mx = _mm_max_ps(mx, p);
    }
    float a[4], b[4];
    _mm_storeu_ps(a, mn);
    _mm_storeu_ps(b, mx);
    out6[0] = a[0]; out6[1] = a[1]; out6[2] = a[2];
    out6[3] = b[0]; out6[4] = b[1]; out6[5] = b[2];
#elif defined(__aarch64__)
    float32x4_t mn = { pos[0], pos[1], pos[2], 0.0f };
    float32x4_t mx = mn;
    uint32_t i = 0;
    for (; i + 4 <= n_verts; i += 4) {
        float32x4x3_t v = vld3q_f32(pos + 3 * i);
        float minx = vminvq_f32(v.val[0]), miny = vminvq_f32(v.val[1]), minz = vminvq_f32(v.val[2]);
        float maxx = vmaxvq_f32(v.val[0]), maxy = vmaxvq_f32(v.val[1]), maxz = vmaxvq_f32(v.val[2]);
        float32x4_t pmn = { minx, miny, minz, 0.0f };
        float32x4_t pmx = { maxx, maxy, maxz, 0.0f };
        mn = vminq_f32(mn, pmn);
        mx = vmaxq_f32(mx, pmx);
    }
    float a[4], b[4];
    vst1q_f32(a, mn);
    vst1q_f32(b, mx);
    for (; i < n_verts; i++) {
        for (int k = 0; k < 3; k++) {
            float v = pos[3 * i + k];
            if (v < a[k]) a[k] = v;
            if (v > b[k]) b[k] = v;
        }
    }
    out6[0] = a[0]; out6[1] = a[1]; out6[2] = a[2];
    out6[3] = b[0]; out6[4] = b[1]; out6[5] = b[2];
#else
    float mn[3] = { pos[0], pos[1], pos[2] };
    float mx[3] = { pos[0], pos[1], pos[2] };
    for (uint32_t i = 1; i < n_verts; i++) {
        for (int k = 0; k < 3; k++) {
            float v = pos[3 * i + k];
            if (v < mn[k]) mn[k] = v;
            if (v > mx[k]) mx[k] = v;
        }
    }
    out6[0] = mn[0]; out6[1] = mn[1]; out6[2] = mn[2];
    out6[3] = mx[0]; out6[4] = mx[1]; out6[5] = mx[2];
#endif
    return 1;
}

uint32_t c_mesh_smooth_normals(const float *pos, const uint32_t *idx, float *out, uint32_t nv, uint32_t ni) {
    if (ni % 3 != 0) return 1;
    if (nv == 0) return ni == 0 ? 0 : 1;
    memset(out, 0, (size_t)nv * 12);
    for (uint32_t t = 0; t < ni; t += 3) {
        uint32_t i0 = idx[t], i1 = idx[t + 1], i2 = idx[t + 2];
        if (i0 >= nv || i1 >= nv || i2 >= nv) return 1;
        const float *p0 = pos + 3 * i0;
        const float *p1 = pos + 3 * i1;
        const float *p2 = pos + 3 * i2;
        float e1x = p1[0] - p0[0], e1y = p1[1] - p0[1], e1z = p1[2] - p0[2];
        float e2x = p2[0] - p0[0], e2y = p2[1] - p0[1], e2z = p2[2] - p0[2];
        float nx = e1y * e2z - e1z * e2y;
        float ny = e1z * e2x - e1x * e2z;
        float nz = e1x * e2y - e1y * e2x;
        out[3 * i0] += nx; out[3 * i0 + 1] += ny; out[3 * i0 + 2] += nz;
        out[3 * i1] += nx; out[3 * i1 + 1] += ny; out[3 * i1 + 2] += nz;
        out[3 * i2] += nx; out[3 * i2 + 1] += ny; out[3 * i2 + 2] += nz;
    }
    for (uint32_t i = 0; i < nv; i++) {
        float x = out[3 * i], y = out[3 * i + 1], z = out[3 * i + 2];
        float l2 = x * x + y * y + z * z;
        if (l2 > 1.1754944e-38f) {
            float inv = 1.0f / sqrtf(l2);
            out[3 * i] = x * inv;
            out[3 * i + 1] = y * inv;
            out[3 * i + 2] = z * inv;
        } else {
            out[3 * i] = 0.0f;
            out[3 * i + 1] = 0.0f;
            out[3 * i + 2] = 0.0f;
        }
    }
    return 0;
}

uint32_t c_mesh_tangents_accum(
    const float *pos,
    const float *uv,
    const uint32_t *idx,
    float *tb,
    uint32_t nv,
    uint32_t ni
) {
    if (ni % 3 != 0) return 1;
    if (nv == 0) return ni == 0 ? 0 : 1;
    memset(tb, 0, (size_t)nv * 24);
    for (uint32_t t = 0; t < ni; t += 3) {
        uint32_t i0 = idx[t], i1 = idx[t + 1], i2 = idx[t + 2];
        if (i0 >= nv || i1 >= nv || i2 >= nv) return 1;
        const float *p0 = pos + 3 * i0;
        const float *p1 = pos + 3 * i1;
        const float *p2 = pos + 3 * i2;
        float e1x = p1[0] - p0[0], e1y = p1[1] - p0[1], e1z = p1[2] - p0[2];
        float e2x = p2[0] - p0[0], e2y = p2[1] - p0[1], e2z = p2[2] - p0[2];
        float du1 = uv[2 * i1] - uv[2 * i0], dv1 = uv[2 * i1 + 1] - uv[2 * i0 + 1];
        float du2 = uv[2 * i2] - uv[2 * i0], dv2 = uv[2 * i2 + 1] - uv[2 * i0 + 1];
        float det = du1 * dv2 - du2 * dv1;
        if (det * det > 1.65e-24f) {
            float inv = 1.0f / det;
            float tx = (e1x * dv2 - e2x * dv1) * inv;
            float ty = (e1y * dv2 - e2y * dv1) * inv;
            float tz = (e1z * dv2 - e2z * dv1) * inv;
            float bx = (e2x * du1 - e1x * du2) * inv;
            float by = (e2y * du1 - e1y * du2) * inv;
            float bz = (e2z * du1 - e1z * du2) * inv;
            float *a0 = tb + 6 * i0, *a1 = tb + 6 * i1, *a2 = tb + 6 * i2;
            a0[0] += tx; a0[1] += ty; a0[2] += tz; a0[3] += bx; a0[4] += by; a0[5] += bz;
            a1[0] += tx; a1[1] += ty; a1[2] += tz; a1[3] += bx; a1[4] += by; a1[5] += bz;
            a2[0] += tx; a2[1] += ty; a2[2] += tz; a2[3] += bx; a2[4] += by; a2[5] += bz;
        }
    }
    return 0;
}

uint32_t c_mesh_tangents_ortho(const float *nrm, const float *tb, float *out, uint32_t nv) {
    for (uint32_t i = 0; i < nv; i++) {
        float nx = nrm[3 * i], ny = nrm[3 * i + 1], nz = nrm[3 * i + 2];
        float tx = tb[6 * i], ty = tb[6 * i + 1], tz = tb[6 * i + 2];
        float bx = tb[6 * i + 3], by = tb[6 * i + 4], bz = tb[6 * i + 5];
        float d = nx * tx + ny * ty + nz * tz;
        float ox = tx - nx * d, oy = ty - ny * d, oz = tz - nz * d;
        float l2 = ox * ox + oy * oy + oz * oz;
        if (l2 > 1.1754944e-38f) {
            float inv = 1.0f / sqrtf(l2);
            out[4 * i] = ox * inv;
            out[4 * i + 1] = oy * inv;
            out[4 * i + 2] = oz * inv;
        } else {
            out[4 * i] = 1.0f;
            out[4 * i + 1] = 0.0f;
            out[4 * i + 2] = 0.0f;
        }
        float cx = ny * tz - nz * ty;
        float cy = nz * tx - nx * tz;
        float cz = nx * ty - ny * tx;
        out[4 * i + 3] = (cx * bx + cy * by + cz * bz < 0.0f) ? -1.0f : 1.0f;
    }
    return 0;
}
