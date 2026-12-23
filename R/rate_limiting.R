#' Rate Limiting for VirusTotal API
#'
#' @description
#' Authenticated requests share a rolling minute and a UTC calendar day
#' within this R session. VirusTotal also counts requests from other clients.
#' See the package options in \code{\link{virustotal}}.
#'
#' @name rate-limiting
#' @keywords internal
#' @family rate limiting
NULL

.virustotal_state <- new.env(parent = emptyenv())

#' Initialize the request log
#'
#' @keywords internal
init_rate_limit <- function() {
  .virustotal_state$requests <- numeric(0)
  .virustotal_state$window_size <- 60
  .virustotal_state$max_requests <- 4
  .virustotal_state$day <- NULL
  .virustotal_state$daily_used <- 0L
  .virustotal_state$session_requests <- 0L
  .virustotal_state$session_retries <- 0L
  .virustotal_state$initialized <- TRUE
}

#' Is the request log initialized?
#'
#' @keywords internal
is_rate_limit_initialized <- function() {
  !is.null(.virustotal_state$initialized) &&
    !is.null(.virustotal_state$requests) &&
    !is.null(.virustotal_state$window_size) &&
    !is.null(.virustotal_state$max_requests)
}

#' Record a performed request
#'
#' Records each HTTP response, including retries, and discards timestamps
#' outside the current minute. The daily count resets separately.
#'
#' @param retry Whether this response was a retry.
#' @return Invisible TRUE
#' @keywords internal
#' @family rate limiting
record_request <- function(retry = FALSE) {
  if (!is_rate_limit_initialized()) {
    init_rate_limit()
  }
  now <- quota_time()
  day <- floor(now / 86400)
  if (!identical(day, .virustotal_state$day)) {
    .virustotal_state$day <- day
    .virustotal_state$daily_used <- 0L
  }
  .virustotal_state$daily_used <- .virustotal_state$daily_used + 1L
  .virustotal_state$session_requests <- .virustotal_state$session_requests + 1L
  if (retry) .virustotal_state$session_retries <- .virustotal_state$session_retries + 1L
  requests <- .virustotal_state$requests
  .virustotal_state$requests <- c(
    requests[requests > now - .virustotal_state$window_size], now
  )
  invisible(TRUE)
}

#' Get current rate limit status
#'
#' @return List with current status information
#' @keywords internal
#' @family rate limiting
get_rate_limit_status <- function() {
  if (!is_rate_limit_initialized()) {
    init_rate_limit()
  }

  now <- quota_time()
  window <- .virustotal_state$window_size
  limit <- getOption("virustotal.requests_per_minute", .virustotal_state$max_requests)
  daily <- getOption("virustotal.requests_per_day")
  assert_count(limit, positive = TRUE, .var.name = "virustotal.requests_per_minute")
  assert_count(daily, positive = TRUE, null.ok = TRUE, .var.name = "virustotal.requests_per_day")

  times <- .virustotal_state$requests
  active <- times[times > now - window]
  used <- length(active)
  # A caller may lower the limit while requests are still in the window.
  wait <- if (used >= limit) active[used - limit + 1] + window - now else 0
  day <- floor(now / 86400)
  today <- if (identical(day, .virustotal_state$day)) .virustotal_state$daily_used else 0

  list(
    requests_used = used,
    max_requests = limit,
    window_size = window,
    requests_remaining = max(0, limit - used),
    wait = wait,
    daily_used = today,
    daily_limit = daily,
    daily_remaining = if (is.null(daily)) Inf else max(0, daily - today),
    seconds_to_midnight = (day + 1) * 86400 - now
  )
}

#' Reset the request log
#'
#' Clears all recorded request times. Useful for testing.
#'
#' @keywords internal
#' @family rate limiting
reset_rate_limit <- function() {
  init_rate_limit()
  invisible(TRUE)
}

quota_time <- function() as.numeric(Sys.time())

quota_sleep <- function(seconds) Sys.sleep(seconds)

quota_delay <- function() {
  if (!isTRUE(getOption("virustotal.throttle", TRUE))) return(0)
  status <- get_rate_limit_status()
  if (status$daily_remaining == 0) {
    stop(virustotal_rate_limit_error(
      "Daily request limit reached. The quota resets at midnight UTC.",
      retry_after = ceiling(status$seconds_to_midnight)
    ))
  }
  status$wait
}

#' Inspect local request usage
#'
#' Counts authenticated responses and retries. Asynchronous polls count at
#' submission, even if the connection fails. Totals include all keys in
#' this R session. Other processes and actual account balances are unknown.
#' @return A list of session totals, retry count, rolling minute usage,
#'   local limits, remaining requests and estimated wait in seconds.
#'   Daily usage resets at midnight UTC. An unset daily cap is unlimited locally.
#' @export
get_quota_usage <- function() {
  usage <- get_rate_limit_status()
  usage$session_requests <- .virustotal_state$session_requests
  usage$session_retries <- .virustotal_state$session_retries
  usage$throttle <- isTRUE(getOption("virustotal.throttle", TRUE))
  if (usage$daily_remaining == 0) usage$wait <- max(usage$wait, usage$seconds_to_midnight)
  if (!usage$throttle) usage$wait <- 0
  usage
}
