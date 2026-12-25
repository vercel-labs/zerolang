// Browser-only WebGPU host for examples/ocean-wasm. The program, camera,
// wave simulation and drawing shader are the example's, not a reimplementation.
async function start(canvas, wasm, shader) {
  const { instance } = await WebAssembly.instantiate(wasm);
  const { memory, buffer_table_ptr, step_frame } = instance.exports;
  const adapter = await navigator.gpu.requestAdapter({
    powerPreference: "low-power",
  });
  if (!adapter) throw new Error("WebGPU unavailable");
  const device = await adapter.requestDevice();
  device.lost.then(fail);
  device.addEventListener("uncapturederror", fail);
  const context = canvas.getContext("webgpu");
  const format = navigator.gpu.getPreferredCanvasFormat();
  context.configure({ device, format, alphaMode: "opaque" });
  const module = device.createShaderModule({ code: shader });
  const pipeline = await device.createRenderPipelineAsync({
    layout: "auto",
    vertex: { module, entryPoint: "vs_main" },
    fragment: { module, entryPoint: "fs_main", targets: [{ format }] },
  });

  // Nine offset/length pairs in fixed WebAssembly memory. Retain views and
  // half-float staging buffers rather than allocating new arrays per frame.
  const table = new Uint32Array(memory.buffer, buffer_table_ptr(), 18);
  const uploads = [];
  const initialUploads = [];
  function buffer(index, usage) {
    const size = table[index * 2 + 1];
    const data = new Uint8Array(memory.buffer, table[index * 2], size);
    const buffer = device.createBuffer({
      size,
      usage: usage | GPUBufferUsage.COPY_DST,
    });
    uploads.push(() => device.queue.writeBuffer(buffer, 0, data));
    return { buffer };
  }
  function texture(index, size, channels, queue = uploads) {
    const data = new Float32Array(
      memory.buffer,
      table[index * 2],
      size * size * channels,
    );
    const packed = new Float16Array(data.length);
    const texture = device.createTexture({
      size: [size, size],
      format: channels === 4 ? "rgba16float" : "rg16float",
      usage: GPUTextureUsage.TEXTURE_BINDING | GPUTextureUsage.COPY_DST,
    });
    queue.push(() => {
      packed.set(data);
      device.queue.writeTexture(
        { texture },
        packed,
        { bytesPerRow: size * channels * 2 },
        [size, size],
      );
    });
    return texture.createView();
  }
  const resources = [
    buffer(0, GPUBufferUsage.UNIFORM),
    device.createSampler({
      addressModeU: "repeat",
      addressModeV: "repeat",
      magFilter: "linear",
      minFilter: "linear",
    }),
    texture(1, 256, 4),
    texture(2, 256, 2),
    texture(3, 256, 4),
    texture(4, 256, 2),
    texture(7, 256, 4, initialUploads),
    texture(8, 128, 4, initialUploads),
    buffer(5, GPUBufferUsage.STORAGE),
    buffer(6, GPUBufferUsage.STORAGE),
  ];
  const group = device.createBindGroup({
    layout: pipeline.getBindGroupLayout(0),
    entries: resources.map((resource, binding) => ({ binding, resource })),
  });

  return async ({ width, time }) => {
    // Keep the same 8:5 camera and CSS crop as the poster on every screen.
    if (canvas.width !== width) {
      canvas.width = width;
      canvas.height = (width * 5) / 8;
    }
    step_frame(canvas.width, canvas.height, time, 0);
    for (const upload of uploads) upload();
    // The first step bakes the two static lookup textures once.
    for (const upload of initialUploads) upload();
    initialUploads.length = 0;
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginRenderPass({
      colorAttachments: [
        {
          view: context.getCurrentTexture().createView(),
          loadOp: "clear",
          storeOp: "store",
          clearValue: [0, 0, 0, 1],
        },
      ],
    });
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, group);
    pass.draw(3);
    pass.end();
    device.queue.submit([encoder.finish()]);
    await device.queue.onSubmittedWorkDone();
  };
}

function fail() {
  self.postMessage("failed");
}

let draw;
self.onmessage = async ({ data }) => {
  try {
    if (data.canvas) {
      draw = await start(data.canvas, data.wasm, data.shader);
      self.postMessage("ready");
    } else {
      await draw(data);
      self.postMessage("drawn");
    }
  } catch {
    fail();
  }
};
