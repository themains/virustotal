#' Look up multiple reports and reuse recent results
#'
#' All four report functions accept a character vector. Each distinct request
#' is made once, after validating the entire vector. One input returns a report.
#' Multiple inputs return a named list in input order. Failed lookups are
#' conditions in that list. Authentication and rate limit errors stop collection.
#' Use [get_detection_summary()] to inspect all outcomes, including failures.
#'
#' @param cache Optional cachem cache, for example
#'   `cachem::cache_mem(max_age = 300, evict = "fifo")`. Reuse the same object
#'   across calls. Entries are separate for each API key. Disk caches store
#'   sensitive report contents. By default nothing is cached.
#' @param refresh Fetch fresh reports and replace matching cache entries.
#' @name report_options
#' @examples
#' \dontrun{
#' cache <- cachem::cache_mem(max_age = 300, evict = "fifo")
#' reports <- domain_report(c("example.org", "example.com"), cache = cache)
#' get_detection_summary(reports)
#' }
NULL

fetch_reports <- function(inputs, resource, normalize, constructor, key, cache, refresh, ...) {
  assert_flag(refresh)
  if (!is.null(cache) && !inherits(cache, "cachem")) {
    stop(virustotal_validation_error("Expected a cachem cache.", "cache"))
  }
  if (!is.character(inputs) || !length(inputs) || !is.null(dim(inputs))) {
    stop(virustotal_validation_error("Expected one or more character identifiers."))
  }
  identifiers <- vapply(inputs, normalize, character(1), USE.NAMES = FALSE)
  paths <- paste0(resource, "/", identifiers)

  lookup <- function(path) {
    if (!is.null(cache)) {
      # Keep API keys and raw identifiers out of cache filenames.
      cache_key <- as.character(openssl::sha256(charToRaw(path), key = charToRaw(key)))
      if (!refresh) {
        cached <- cache$get(cache_key, missing = NULL)
        if (!is.null(cached)) return(cached)
      }
    }
    report <- constructor(vt_get(path = path, key = key, ...))
    if (!is.null(cache)) cache$set(cache_key, report)
    report
  }

  if (length(paths) == 1L) return(lookup(paths))
  distinct <- unique(paths)
  reports <- lapply(distinct, function(path) {
    tryCatch(lookup(path), virustotal_error = function(error) {
      if (inherits(error, c("virustotal_auth_error", "virustotal_rate_limit_error"))) stop(error)
      virustotal_error(conditionMessage(error), status_code = error$status_code, call = NULL)
    })
  })
  results <- reports[match(paths, distinct)]
  names(results) <- inputs
  results
}

#' Extract detection counts or individual engine results
#'
#' @param report A file, domain, IP or URL report, an analysis from
#'   [get_analysis()], or a batch returned by a report function.
#' @return A data frame with one row per input for the summary or one row
#'   per engine for engine results. No requests are made. Missing categories
#'   are NA. Failed batch lookups have an error in the summary and no engine rows.
#' @export
get_detection_summary <- function(report) {
  reports <- report_list(report)
  categories <- c(
    "malicious", "suspicious", "undetected", "harmless", "timeout",
    "confirmed-timeout", "failure", "type-unsupported"
  )
  rows <- lapply(seq_along(reports), function(index) {
    item <- reports[[index]]
    fields <- item$data$attributes
    counts <- fields$last_analysis_stats %||% fields$stats
    row <- data.frame(
      input = names(reports)[index], id = item$data$id %||% NA_character_,
      status = fields$status %||% NA_character_,
      error = if (inherits(item, "error")) conditionMessage(item) else NA_character_
    )
    for (category in categories) {
      row[[chartr("-", "_", category)]] <- counts[[category]] %||% NA_integer_
    }
    row
  })
  do.call(rbind, rows)
}

#' @rdname get_detection_summary
#' @export
get_engine_results <- function(report) {
  reports <- report_list(report)
  rows <- lapply(seq_along(reports), function(index) {
    fields <- reports[[index]]$data$attributes
    engines <- fields$last_analysis_results %||% fields$results
    data.frame(
      input = rep(names(reports)[index], length(engines)),
      engine = names(engines) %||% character(),
      category = text_field(engines, "category"),
      result = text_field(engines, "result"),
      method = text_field(engines, "method"),
      engine_version = text_field(engines, "engine_version"),
      engine_update = text_field(engines, "engine_update")
    )
  })
  do.call(rbind, rows)
}

report_list <- function(report) {
  if (is.list(report) && is.list(report[["data"]]) &&
        !is.null(report[["data"]][["id"]])) {
    return(stats::setNames(list(report), report$data$id))
  }
  if (!is.list(report) || !length(report) || is.null(names(report)) ||
        !all(vapply(report, inherits, logical(1), c("virustotal_response", "virustotal_error")))) {
    stop(virustotal_validation_error("Expected a report or batch of reports.", "report"))
  }
  report
}

text_field <- function(items, field) {
  vapply(items, function(item) item[[field]] %||% NA_character_, character(1), USE.NAMES = FALSE)
}
