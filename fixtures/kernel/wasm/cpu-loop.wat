(module
  (import "membrane" "call" (func $call (param i32 i32) (result i32)))
  (memory (export "memory") 1 64)
  (data (i32.const 1024) "{\"frame\":\"membrane.kernel.v1\",\"method\":\"capability.request\",\"params\":{\"capability\":\"tools\",\"target\":\"kernel_echo\",\"pluginId\":\"kernel-fixture\",\"instanceEpoch\":1}}")
  (func (export "run") (result i32)
    (drop (call $call (i32.const 1024) (i32.const 161)))
    (loop $forever
      (br $forever))
    (unreachable)))
