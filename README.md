
<!-- README.md is generated from README.Rmd. Edit that file, then knit. -->

# virustotal: R Client for the VirusTotal API v3

[![R-CMD-check](https://github.com/themains/virustotal/actions/workflows/R-CMD-check.yml/badge.svg)](https://github.com/themains/virustotal/actions/workflows/R-CMD-check.yml)
[![lint](https://github.com/themains/virustotal/actions/workflows/lint.yml/badge.svg)](https://github.com/themains/virustotal/actions/workflows/lint.yml)
[![codecov](https://codecov.io/gh/themains/virustotal/branch/master/graph/badge.svg)](https://app.codecov.io/gh/themains/virustotal)
[![CRAN
status](https://www.r-pkg.org/badges/version/virustotal)](https://cran.r-project.org/package=virustotal)
[![lifecycle](https://img.shields.io/badge/lifecycle-stable-brightgreen.svg)](https://lifecycle.r-lib.org/articles/stages.html#stable)
![Total CRAN
downloads](https://cranlogs.r-pkg.org/badges/grand-total/virustotal)

Use [VirusTotal](https://www.virustotal.com), a Google service that
analyzes files and URLs for viruses, worms, trojans and other malware,
categorizes the content hosted by a domain using a variety of prominent
services, and provides passive DNS information, among other things.

The package covers the VirusTotal API v3: file, URL, domain and IP
reports; scanning and rescanning; IoC relationships; sandbox behavior
artifacts; comments and votes. Requests are paced to the public API’s
4-per-minute allowance automatically, transient failures are retried
honoring the server’s `Retry-After`, and API failures surface as typed R
conditions you can `tryCatch` on. Files larger than 32 MiB use a
single-use upload URL; these uploads are not automatically retried.

### Installation

From CRAN:

``` r
install.packages("virustotal")
```

Development version from GitHub:

``` r
# install.packages("pak")
pak::pak("themains/virustotal")
```

### Quick start

Get a key from [your VirusTotal API key
page](https://www.virustotal.com/gui/my-apikey), then:

``` r
library(virustotal)
set_key("your_api_key") # or set VIRUSTOTAL_API_KEY in .Renviron

# What does VirusTotal know about a domain, an IP, a file hash, a URL?
domain_report("google.com")
ip_report("8.8.8.8")
file_report("99017f6eebbac24f351415dd410d522d")
url_report("http://www.google.com")

# Submit new things for analysis
scan_url("https://example.org")
scan_file("suspicious.exe")

# Errors are typed conditions
tryCatch(
  file_report("0123456789abcdef0123456789abcdef"),
  virustotal_error = function(e) message("VT said: ", conditionMessage(e))
)
#> VT said: Resource not found.
```

By default, the client allows four requests in a rolling 60-second
window. After four quick requests, the fifth waits until the oldest
expires. Retries count too. To use a different rate, set
`options(virustotal.requests_per_minute = 20)`. To manage pacing
yourself, set `options(virustotal.throttle = FALSE)`.

VirusTotal enforces the [public
quota](https://docs.virustotal.com/reference/public-vs-premium-api) of
500 requests a day. To also stop locally at 500, set
`options(virustotal.requests_per_day = 500)`. The local counter resets
at midnight UTC and covers all keys in the current R session. Other
processes can spend part of your quota.

The
[vignette](https://themains.github.io/virustotal/articles/using_virustotal.html)
walks through the full surface:

``` r
vignette("using_virustotal", package = "virustotal")
```

### License

Released under the [MIT License](https://opensource.org/license/mit).
