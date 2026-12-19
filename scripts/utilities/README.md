# Firmware Extraction Utilities

Extract and decode iOS firmware images so the kernelcache and SPTM binaries can be used as fuzzer targets.

## Scripts

- **advanced_im4p_extract.py**: IM4P (Image4) extraction. Parses the firmware container, extracts kernel/SPTM payloads, and checks the Image4 manifest.
- **lzfse_im4p_extract.py**: LZFSE decompression for extracted IM4P payloads. Validates checksums and writes the raw binary.

## Quick start

```bash
python advanced_im4p_extract.py --ipsw firmware.ipsw --output ./targets/firmware
python lzfse_im4p_extract.py --input kernel.im4p --output ./targets/kernelcache
```

## Dependencies

- Python 3.8+
- `cryptography`
- `lzfse`

Apple firmware is not included in this repository. Use firmware you are authorized to analyze.
