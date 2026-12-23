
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

Look up a file hash, URL, domain or IP address in
[VirusTotal](https://www.virustotal.com). Compare detection counts
across reports or inspect individual engines. You can also submit files
and URLs, check scan progress, read comments, and retrieve sandbox
reports.

### API coverage

The installed coverage table maps the 85 entries in VirusTotal’s
reputation and enrichment reference to R functions. A blank cell means
there is no dedicated wrapper. Coverage refers to operations. Individual
options and account permissions vary. Enterprise administration, private
scanning, hunting and feeds fall outside this table. To inspect your
installed version, run

``` r
coverage <- read.csv(system.file("api_coverage.csv", package = "virustotal"))
subset(coverage, !nzchar(r_functions), select = c(family, operation))
```

The client allows four requests per rolling minute by default. It
reports API failures as typed conditions. Files larger than 32 MiB use a
single-use upload URL. The client never retries these uploads
automatically.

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

### Working with results

A vector of identifiers requests each distinct report once. The summary
preserves input order and shows lookup failures in an `error` column.
Both extractors work locally on the reports you already have.

``` r
reports <- domain_report(c("example.org", "example.com"))
get_detection_summary(reports)
get_engine_results(reports)
get_quota_usage()
```

To reuse recent reports across calls, pass the same cache to each
lookup. Caching is off by default. This example keeps results in memory
for five minutes.

``` r
cache <- cachem::cache_mem(max_age = 300, evict = "fifo")
domain_report("example.org", cache = cache)
domain_report("example.org", cache = cache, refresh = TRUE)
```

Collections return one page by default. Set `max_results` for a total
row limit and `limit` for the page size. Each page costs a request. Use
`max_results = Inf` only if you want every available page.

``` r
comments <- get_domain_comments("example.org", max_results = 20, simplify = TRUE)
attr(comments, "pages_read")
cursor <- attr(comments, "next_cursor")
if (!is.null(cursor)) {
  more <- get_domain_comments("example.org", cursor = cursor, simplify = TRUE)
}
```

A new scan runs on VirusTotal. Save its ID to check later with
`get_analysis(scan$data$id)`, or wait in R. Each status check uses
quota.

``` r
scan <- scan_url("https://example.org")
analysis <- wait_for_analysis(scan, timeout = 120)
get_detection_summary(analysis)
```

For an interactive session or a Shiny app, install `promises` and
`later` and choose this alternative to blocking. The callback runs when
VirusTotal finishes. Keep the R session running while the promise is
pending.

``` r
pending <- wait_for_analysis(scan, async = TRUE)
promises::then(
  pending,
  function(analysis) print(get_detection_summary(analysis)),
  function(error) message(conditionMessage(error))
)
```

The
[vignette](https://themains.github.io/virustotal/articles/using_virustotal.html)
covers the other endpoints.

``` r
vignette("using_virustotal", package = "virustotal")
```

### License

Released under the [MIT License](https://opensource.org/license/mit).
