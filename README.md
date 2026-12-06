# ptrace-syscall-trace

基于 `ptrace(PTRACE_SYSCALL)` 的系统调用跟踪器，单文件 C++。交叉编译后可直接推到 Android 上跑。

## 原理

`PTRACE_SYSCALL` 会让目标进程在**每次进入系统调用前**和**退出系统调用后**各停一次。所以一轮完整的调用要读两次寄存器，靠一个 `pending_sysno` 变量配对：

```c
long sysno = (long)regs.regs[8];   // x8 = 系统调用号

if (pending_sysno == -1) {
    pending_sysno = sysno;          // 第一次停：记下调用号和参数
    a0 = regs.regs[0]; ...
} else {
    long ret_val = (long)regs.regs[0];  // 第二次停：x0 是返回值
    // 输出
    pending_sysno = -1;
}
```

寄存器结构用 `NT_PRSTATUS` 取：

```c
struct user_pt_regs regs;
struct iovec iov = { &regs, sizeof(regs) };
ptrace(PTRACE_GETREGSET, target, (void*)(long)NT_PRSTATUS, &iov);
```

## 参数还原

只打寄存器值意义有限。对几个路径类调用额外读字符串：

| 调用号 | 函数 | 字符串参数 |
|---|---|---|
| 56 | `openat` | `x1` |
| 221 | `execve` | `x0` |
| 35 | `unlinkat` | `x1` |
| 79 | `newfstatat` | `x1` |
| 78 | `readlinkat` | `x1` |
| 276 | `renameat2` | `x1` |
| 439 | `faccessat2` | `x1` |

读远端内存不走 `process_vm_readv()` 的 glibc/bionic 包装（bionic 里这个声明缺失），直接发系统调用：

```c
syscall(__NR_process_vm_readv, pid, &local, 1, &remote, 1, 0);
```

## syscall 表

内置 aarch64 完整调用号表，覆盖 0–293 加上 424–448。后半段是近几年新加的：`io_uring_*`（425–427）、`open_tree` / `move_mount` / `fsopen` 这批 mount API v2（428–433）、`pidfd_open` / `clone3` / `openat2`（434–437）、`landlock_*`（444–446）、`memfd_secret`（447）。

带这表的好处是能直接打名字，不用每次查 `asm-generic/unistd.h`。

## 输出

```
[000123] syscall openat(0xffffff9c, 0x7ffd..., 0x0, ...) | str:"/data/local/tmp/x" = 3
```

颜色区分：`read`/`write` 系绿色、socket 系青色、内存系洋红、`exit` 红色、信号系黄色。

`SHOW_ONLY_FILE_OP` 宏改成 `1` 会只输出文件操作类调用，屏蔽 `read` / `write` / `futex` / `clock_gettime` 这些高频噪音 —— 不滤的话一秒能刷几千行。

## 用法

```bash
./syscall-moniter
输入进程 PID: 12345
```

需要 root（`ptrace` 附加到不属于自己的进程需要 `CAP_SYS_PTRACE`）。

## 已知取舍

- 单步跟踪，被跟踪进程会慢几十倍
- 只处理单线程。多线程目标要额外加 `PTRACE_O_TRACECLONE` 并在 `clone` 事件里递归 attach 新线程
- 看得到 seccomp 之前的调用，看不到被拦下来的那次（要 `PTRACE_O_TRACESECCOMP` + `PTRACE_GETEVENTMSG`）
- 参数打印是"原样寄存器值"，不是解析后的语义。真要解析 `openat` 的 `flags` 得自己查位

## 编译

```bash
aarch64-linux-gnu-g++ -O2 -static -o syscall-moniter syscall-moniter.cpp
```

静态链接，避免 Android 上 bionic 版本对不上。