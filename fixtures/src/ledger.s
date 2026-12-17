# Inert x86-64 PE fixture: calculate a constant and return. No system calls.
.text
.globl ledger_entry
.globl ledger_value
ledger_entry:
    call ledger_value
    ret
ledger_value:
    mov $42,%eax
    ret
.section .rdata,"a"
.asciz "ATW_SYNTHETIC_RECORD_V1"
.asciz "ledger.example.test"
