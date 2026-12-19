# Testing & Validation

**Purpose:** Test harnesses and kernel functionality validation

## Scripts

### Harness Testing
- **test_harnesses.ps1** — PowerShell: Comprehensive test suite for all fuzzing harnesses
  - Domain Dispatch harness
  - Hibernation harness
  - MTE harness
  - MIE Region harness
  - MIE Pmap harness
  - GMMU harness
  - Validates: AFL++ integration, payload generation, crash detection

### Kernel Testing
- **test_kernel_harness.py** — Python: Low-level kernel harness validation
  - SPTM syscall wrapper testing
  - Memory management verification
  - Privilege level validation
  - ARM64e code signing verification

## Quick Start

### Test All Harnesses
```powershell
.\test_harnesses.ps1
```

### Test Kernel Layer
```bash
python test_kernel_harness.py
```

## Test Coverage

✅ Payload generation correctness
✅ SPTM syscall invocation
✅ Crash detection accuracy
✅ Memory bounds checking
✅ Code signing validation (ARM64e)
✅ Privilege escalation paths

## Expected Output

- **Passed:** ✅ All tests pass
- **Failed:** ❌ Specific assertion with line number
- **Warnings:** ⚠️ Non-critical issues (deprecated APIs, etc.)

## CI/CD Integration

These tests run automatically:
- Before campaign launches (validation phase)
- After fuzzer updates (regression testing)
- Daily sanity checks

## Troubleshooting

If tests fail, check:
1. iOS SDK availability
2. ARM64e support (Xcode)
3. SPTM kernel headers
4. Memory availability for heap spray tests
