// What the layer tells chapulin about the CPU: the value every ch_cfg.cpu
// of the layer holds (cpu_cfg.h, docs/openssl.md, "The CPU").
//
// chapulin probes nothing, and a session runs its fast paths only where
// its caller states what the CPU has and how its instructions run. A
// program written against OpenSSL makes no such statement, so the layer
// makes it, by the rule the owner gave stdx on 2026-11-26:
//
//   - x86-64: the bits for the instructions the CPU and the system
//     report, and CH_CPU_CONSTANT_TIME_AES and
//     CH_CPU_CONSTANT_TIME_MULTIPLY on every core. AES-NI, PCLMULQDQ and
//     the widening multiply are on Intel's list of instructions whose
//     time does not depend on their data, and no program can read DOITM.
//   - arm64 with FEAT_DIT: every CH_CPU_CONSTANT_TIME_ bit the CPU has
//     instructions for, because each call of the layer that runs
//     chapulin's code sets PSTATE.DIT on its thread first and puts the
//     thread's earlier value back when it returns.
//   - arm64 without FEAT_DIT: CH_CPU_PROBED and the presence bits alone,
//     so a session runs ChaCha20 on the portable multiply.
#ifndef CHAPULIN_OPENSSL_CPU_STATEMENT_H
#define CHAPULIN_OPENSSL_CPU_STATEMENT_H

#include <stdint.h>

// The ch_cfg.cpu value for this CPU. The first call probes, and every
// later call returns the same value. It is true on a thread between
// cpu_timing_enter and cpu_timing_leave.
uint32_t cpu_statement_value(void);

// Sets PSTATE.DIT on the calling thread where the CPU has FEAT_DIT, and
// returns what cpu_timing_leave takes to put the earlier value back. On
// x86-64 the two do nothing. Every call of the layer that runs
// chapulin's code sits between the two.
uint64_t cpu_timing_enter(void);
void cpu_timing_leave(uint64_t entered);

#endif
