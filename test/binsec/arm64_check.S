// The check of tools/binsec_arm64.py's output (docs/decisions.md 350).
// test/ct-binsec.sh runs each entry under BINSEC with the script's lines
// for this binary, and holds each register to the value that the Arm
// Architecture Reference Manual gives, through the asserts of
// test/binsec/arm64_check.ini. Without the script's lines each entry must
// fail: that run is the control of the two faults of BINSEC dfe4739, and a
// BINSEC that has fixed one fails its control.
//
// tbl_start runs TBL with a table of one, two and four registers, and with
// 16 and 8 result bytes. The indexes are past each table's end for some
// bytes, where the result byte is 0.
//
// upper_start makes five writes of fewer than 128 bits into registers whose
// bits are all ones. Each write sets the bits above it to zero.

        .text
        .globl  tbl_start
        .globl  upper_start
        .globl  done

tbl_start:
        adr     x1, tables
        ldp     q0, q1, [x1]
        ldp     q2, q3, [x1, #32]
        ldr     q4, [x1, #64]
        tbl     v5.16b, { v0.16b }, v4.16b
        tbl     v6.16b, { v0.16b, v1.16b }, v4.16b
        tbl     v7.16b, { v0.16b, v1.16b, v2.16b, v3.16b }, v4.16b
        movi    v8.16b, #0xff
        tbl     v8.8b, { v0.16b }, v4.8b
        mov     x10, v5.d[0]
        mov     x11, v5.d[1]
        mov     x12, v6.d[0]
        mov     x13, v6.d[1]
        mov     x14, v7.d[0]
        mov     x15, v7.d[1]
        mov     x16, v8.d[0]
        mov     x17, v8.d[1]
        b       done

upper_start:
        adr     x1, tables
        movi    v0.16b, #0xff
        movi    v1.8h, #1
        addv    h0, v1.8h
        movi    v2.16b, #0xff
        ldr     d2, [x1]
        movi    v3.16b, #0xff
        xtn     v3.8b, v1.8h
        movi    v4.16b, #0xff
        movi    v5.16b, #0xff
        ldp     s4, s5, [x1]
        movi    v6.16b, #0xff
        mov     w2, #0x1234
        fmov    s6, w2
        mov     x10, v0.d[0]
        mov     x11, v0.d[1]
        mov     x12, v2.d[1]
        mov     x13, v3.d[0]
        mov     x14, v3.d[1]
        mov     x15, v4.d[1]
        mov     x16, v5.d[0]
        mov     x17, v6.d[0]
        mov     x18, v6.d[1]
        b       done

done:
        b       done

        .p2align 4
// Four table registers, byte j of register k holding 0x10 * (k + 1) + j,
// then the indexes.
tables:
        .byte   0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
        .byte   0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
        .byte   0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27
        .byte   0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
        .byte   0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
        .byte   0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
        .byte   0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
        .byte   0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f
        .byte   0x00, 0x0f, 0x10, 0x1f, 0x20, 0x3f, 0x40, 0xff
        .byte   0x01, 0x11, 0x21, 0x31, 0x80, 0x12, 0x33, 0x41
