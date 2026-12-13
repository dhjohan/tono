(module
  (import "membrane" "call" (func $call (param i32 i32) (result i32)))
  (memory (export "memory") 1 64)
  (data (i32.const 1024) "{\"frame\":\"membrane.kernel.v1\",\"method\":\"capability.request\",\"params\":{\"capability\":\"tools\",\"target\":\"kernel_sibling\",\"pluginId\":\"kernel-fixture\",\"instanceEpoch\":2}}")
  (func (export "run") (result i32)
    (drop (call $call (i32.const 1024) (i32.const 164)))
    i32.const 0))
