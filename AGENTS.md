# AGENTS.md

This file provides guidance to coding agents working in this repository.

## Project Overview

This is an R package (`virustotal`) that provides an R client for the VirusTotal Public API v3.0. VirusTotal is a Google service that analyzes files and URLs for malware, provides domain categorization, and offers passive DNS information.

## Key Development Commands

### Testing
```bash
# Run all tests
R -e "devtools::test()"

# Run tests using testthat directly
R -e "testthat::test_dir('tests/testthat')"

# Run package checks (includes tests)
R CMD check .
```

### Linting
```bash
# Run lintr (mentioned in DESCRIPTION suggests)
R -e "lintr::lint_package()"
```

### Building and Installation
```bash
# Build package
R CMD build .

# Install from source
R CMD INSTALL .

# Development installation with devtools
R -e "devtools::install(build_vignettes = TRUE)"

# Build documentation
R -e "devtools::document()"

# Build pkgdown site
R -e "pkgdown::build_site()"
```

## Architecture

### Core Components

1. **Authentication**: `R/set_key.R` - Manages API key storage in `VIRUSTOTAL_API_KEY` and `VirustotalToken`

2. **HTTP Layer**: `R/virustotal.R` - Contains base GET/POST functions:
   - `vt_get()`, `vt_post()` for v3 API
   - `vt_request()` configures the client throttle
   - `virustotal_check()` handles response validation

3. **API Endpoints**: Individual R files for each API endpoint:
   - File operations: `scan_file.R`, `file_report.R`, `rescan_file.R`
   - URL operations: `scan_url.R`, `url_report.R`
   - IP operations: `ip_report.R`, `get_ip_info.R`, `get_ip_votes.R`, etc.
   - Domain operations: `domain_report.R`, `get_domain_info.R`, etc.
   - Comments/votes: `post_file_comments.R`, `post_file_votes.R`, etc.

### Rate Limiting
The client checks the rolling request log before requests and retries. The default is four per minute. Users can adjust or disable pacing and opt into a daily limit.

### API Versions
- HTTP requests use API v3 through `vt_get()`, `vt_post()`, and `vt_get_raw()`.
- v3 API uses `x-apikey` header for authentication

## Testing Notes

The offline suite uses mocks and local HTTP/HTTPS servers and needs no API key.
Live tests require `VT_INTEGRATION=true` and a configured API key.

On Windows, start a fresh R process with `CURL_SSL_BACKEND=openssl` before
running `devtools::test()` so the HTTPS fixtures can use their private CA
bundle. `R CMD check` sets this in `tests/testthat.R` before loading curl.

## Package Structure

Standard R package structure with roxygen2 documentation. Uses pkgdown for website generation. Exports 20+ functions for interacting with VirusTotal API endpoints.