#' Get Analysis Results
#'
#' Retrieves the results of a file or URL analysis by its analysis ID.
#'
#' @param id Analysis ID (character string). Required.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return list containing analysis results including status and detection stats
#'
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference/analysis}
#'
#' @seealso \code{\link{set_key}} for setting the API key
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' get_analysis(id = 'NjY0MjRlOTFjMDIyYTkyNWM0NjU2NWQzYWNlMzFmZmI6MTI4NTk')
#' }
get_analysis <- function(id = NULL, ...) {
  assert_character(id, len = 1, any.missing = FALSE, min.chars = 1)

  vt_get(path = paste0("analyses/", id), ...)
}

#' Wait for a submitted analysis
#'
#' By default this blocks the current R session. Save the scan
#' response and call [get_analysis()] later instead. Each poll uses quota.
#' Polls use one HTTP attempt each. The timeout includes quota waits and
#' limits the time allowed for each request.
#'
#' @param scan Response from [scan_file()] or [scan_url()], or an analysis ID.
#' @param timeout Positive number of seconds to wait overall.
#' @param interval Positive number of seconds between polls.
#' @param key API key for this request.
#' @param async Return a promise immediately. Requires promises and later.
#'   The R event loop must run for requests and timers to make progress.
#' @return A completed analysis or a promise for one. A `virustotal_analysis_timeout` condition
#'   contains `analysis_id` so callers can resume without resubmitting.
#' @export
wait_for_analysis <- function(scan, timeout = 120, interval = 15, key = vt_key(),
                              async = FALSE) {
  assert_flag(async)
  id <- if (is.list(scan)) scan$data$id else scan
  assert_string(id, min.chars = 1)
  for (duration in list(timeout, interval)) {
    if (!test_number(duration, lower = 0, finite = TRUE) || duration == 0) {
      stop(virustotal_validation_error("Timeout and interval must be positive seconds."))
    }
  }
  deadline <- quota_time() + timeout
  request_timeout <- getOption("virustotal.timeout", 60)
  timed_out <- function() {
    error <- virustotal_error("Analysis timed out. Resume with the original analysis ID.")
    error$analysis_id <- id
    class(error) <- c("virustotal_analysis_timeout", class(error))
    stop(error)
  }
  complete <- function(analysis) {
    status <- analysis$data$attributes$status
    if (identical(status, "completed")) return(TRUE)
    if (test_string(status) && status %in% c("queued", "in-progress")) return(FALSE)
    stop(virustotal_error("VirusTotal returned an unknown analysis status."))
  }
  poll <- function() {
    remaining <- deadline - quota_time()
    if (remaining <= 0) timed_out()
    request <- vt_request(paste0("analyses/", id), key)
    request <- req_timeout(request, min(remaining, request_timeout))
    request <- req_retry(request, max_tries = 1)
    if (async) return(poll_async(request))
    vt_body_json(vt_perform(request))
  }
  handle_error <- function(error) {
    if (quota_time() >= deadline) timed_out()
    stop(error)
  }

  if (async) {
    if (!requireNamespace("promises", quietly = TRUE) ||
          !requireNamespace("later", quietly = TRUE)) {
      stop("Install promises and later to wait asynchronously.")
    }
    force(key)
    schedule <- function(delay = 0) {
      delay <- max(delay, quota_delay())
      if (quota_time() + delay >= deadline) timed_out()
      if (delay > 0) {
        # Other requests may consume the next slot before this timer fires.
        timer <- promises::promise(function(resolve, reject) {
          later::later(function() resolve(NULL), delay)
        })
        return(promises::then(timer, function(value) schedule()))
      }
      promises::then(poll(), function(analysis) {
        if (complete(analysis)) return(analysis)
        schedule(interval)
      })
    }
    pending <- promises::then(promises::promise_resolve(NULL), function(value) schedule())
    return(promises::catch(pending, handle_error))
  }

  delay <- 0
  repeat {
    delay <- max(delay, quota_delay())
    if (quota_time() + delay >= deadline) timed_out()
    if (delay > 0) quota_sleep(delay)
    analysis <- tryCatch(poll(), virustotal_error = handle_error)
    if (complete(analysis)) return(analysis)
    delay <- interval
  }
}

poll_async <- function(request) {
  # Reserve the slot before yielding control to other pending polls.
  record_request()
  pending <- httr2::req_perform_promise(request, pool = curl::new_pool())
  promises::then(pending, function(response) {
    virustotal_check(response)
    vt_body_json(response)
  }, function(error) {
    stop(virustotal_error(conditionMessage(error)))
  })
}
