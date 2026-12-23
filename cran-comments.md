## Reason for update

Version 0.9.0 adds paginated results, report caching and asynchronous
polling. It validates file hashes and page sizes before sending requests.
Eight sandbox functions now use American English names. NEWS lists the
replacements. The underlying API paths are unchanged.

## Local checks

On macOS 27.0.1 (arm64) with R 4.6.0, R CMD check --as-cran including
incoming checks and the PDF manual completed with 0 errors, 0 warnings
and 0 notes. The development suite passed 837 assertions offline. The
two tests requiring credentials passed separately with seven assertions.

## Reverse dependency

CRAN rdomains 0.8.0 passed R CMD check in separate libraries with
virustotal 0.8.0 and 0.9.0. Both runs passed 585 assertions and skipped 33.
