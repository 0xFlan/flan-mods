// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 RetailStack contributors
//
// Own K3 PIC stub for Flan's Jailbreak v1 (PS5 14.42 hybrid build).
// ABI: uint64_t rs_k3_stub(const uint64_t *data_page)
//   RDI = own data page pointer (nonce at offset 0)
//   RAX = 64-bit nonce read from [RDI]
// No relocations, no external symbols, no absolute addresses. Fixture-only;
// it has not run on a console and makes no hardware claim.

.intel_syntax noprefix
.text
.global rs_k3_stub
.type rs_k3_stub, @function
rs_k3_stub:
    endbr64
    mov rax, qword ptr [rdi]
    ret
.size rs_k3_stub, .-rs_k3_stub
