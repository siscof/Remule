# Draft report for aMule-org: the static Linux build crashes on CPUs without BMI2

A draft of an issue for https://github.com/amule-org/amule, not yet filed. It is kept here for whoever files it.

---

**Title:** Static Linux build: amuled dies with SIGILL at start on CPUs without BMI2 (GMP built for the build host)

**What happens**

On an Intel Celeron N5095 (Jasper Lake, no BMI2), the static `amuled` built by `packaging/linux/static` exits at once: the process gets SIGILL, aMule's crash handler prints a header with no backtrace, and it ends with SIGABRT (exit 134):

```
A fatal error has occurred and aMule has crashed.
...
Current version is: aMuleD GIT compiled with wxBase v3.4.0 and Boost 1.84 (Snapshot: rev. 3.2.0-729-gafa6a5ca)
```

`amuled --version` still works, because the crash happens during start-up.

Under gdb, the faulting instruction is a BMI2 `mulx` in the `amuled` executable itself:

```
Program received signal SIGILL, Illegal instruction.
=> 0x7ffff77831b7:	mulx   %rdx,%r10,%r11
```

**Why**

`packaging/linux/static/Dockerfile` configures GMP with `./configure --prefix=/usr/local --enable-static --disable-shared` (line 123 on master, `b66cc250`). Without `--enable-fat`, GMP's configure picks the code paths of the CPU it is built on. A GitHub runner has BMI2, so the static library uses `mulx`. The binary is stripped, so the function was not named; but `--enable-fat` alone makes the crash go away (below), which points at GMP.

**Fix**

Configure GMP with `--enable-fat`. GMP then carries code for every x86-64 generation and chooses one at run time. With that one change, the same commit (`afa6a5ca`) built the same way runs on this machine: Remule's CI applies it before building (`sed -i 's#cd /tmp/gmp && ./configure #cd /tmp/gmp \&\& ./configure --enable-fat #'`), and that build has been used for its NAT traversal interop runs here since.

**Affected**

Any x86-64 CPU without BMI2 should be affected: Intel before Haswell, Atom, Celeron and Pentium Silver (Goldmont, Tremont), and AMD before Excavator. Only the static build is affected. Distribution packages link the system GMP, which is usually built fat.

**Tested**

- Celeron N5095, Fedora 45, kernel 7.3: the build from `packaging/linux/static` at `afa6a5ca` crashes as above.
- The same build with `--enable-fat` runs.
- Not tested on another CPU without BMI2.
