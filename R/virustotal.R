#' @title virustotal: Access Virustotal API
#'
#' @description Access virustotal API. See \url{https://www.virustotal.com/}.
#'   Details about API calls: \url{https://docs.virustotal.com/reference}.
#'
#' You will need credentials to use this application.
#' If you haven't already, get the API Key at \url{https://www.virustotal.com/}.
#'
#' @section Options:
#' \describe{
#'   \item{\code{virustotal.timeout}}{Request timeout in seconds. Default 60.}
#'   \item{\code{virustotal.max_tries}}{Maximum attempts per request; retries
#'     honor HTTP 429/503 and their \code{Retry-After} header. Default 3.}
#'   \item{\code{virustotal.max_retry_wait}}{Maximum wait in seconds for a
#'     server's \code{Retry-After} header. A finite non-negative number.
#'     Default 60. Missing or invalid headers use httr2's backoff policy.}
#'   \item{\code{virustotal.requests_per_minute}}{Client-side throttle.
#'     Default 4 in a rolling 60-second window.}
#'   \item{\code{virustotal.requests_per_day}}{Optional daily limit. Disabled by default.
#'     At the daily limit the client signals a \code{virustotal_rate_limit_error}
#'     with the seconds until midnight UTC. Both limits apply to authenticated
#'     responses across keys in this R session, including retries.}
#'   \item{\code{virustotal.throttle}}{Set \code{FALSE} to disable the
#'     client-side throttle entirely. Default \code{TRUE}.}
#' }
#'
#' @importFrom httr2 request req_url_path req_headers_redacted req_user_agent req_timeout
#' @importFrom httr2 req_error req_retry req_url_query req_method
#' @importFrom httr2 req_body_json req_body_form req_body_multipart req_perform
#' @importFrom httr2 resp_status resp_header resp_body_string resp_body_raw url_parse
#' @importFrom httr2 resp_retry_after
#' @importFrom jsonlite fromJSON
#' @importFrom curl form_file
#' @importFrom openssl base64_encode
#' @importFrom checkmate assert_character assert_count assert_file_exists assert_string
#' @importFrom checkmate test_number test_string
#' @importFrom checkstring is_hex
#' @importFrom rlang %||%
#' @importFrom tools toTitleCase
#' @importFrom utils packageVersion
#' @author Gaurav Sood
"_PACKAGE"

vt_base_url <- "https://www.virustotal.com/api/v3"

#' Build the shared request object
#'
#' Every endpoint funnels through here, so the user agent, timeout, retry
#' policy and client-side throttle apply uniformly -- including the binary
#' download endpoints that used to bypass them.
#'
#' @param path Path below \code{/api/v3}, already assembled.
#' @param key A character string containing the VirusTotal API key.
#' @return An \code{httr2} request.
#' @keywords internal
vt_request <- function(path, key = vt_key()) {
  req <- request(vt_base_url)
  req <- req_url_path(req, url_parse(vt_base_url)$path, path)
  req <- req_headers_redacted(req, `x-apikey` = key)
  # curl forwards custom headers on redirects. Only binary GETs follow a signed link.
  req <- httr2::req_options(req, followlocation = FALSE)
  req <- req_user_agent(req, paste0(
    "virustotal-r/", packageVersion("virustotal"),
    " (https://github.com/themains/virustotal)"
  ))
  req <- req_timeout(req, getOption("virustotal.timeout", 60))
  # Status handling stays ours: virustotal_check() turns failures into the
  # package's condition classes, so httr2's own conversion is switched off.
  # req_retry() still honors 429/503 and Retry-After before we ever see the
  # response; its transience logic is independent of is_error.
  req <- req_error(req, is_error = function(resp) FALSE)
  max_retry_wait <- getOption("virustotal.max_retry_wait", 60)
  if (!test_number(max_retry_wait, lower = 0, finite = TRUE)) {
    stop(virustotal_validation_error(
      message = "virustotal.max_retry_wait must be a finite non-negative number",
      parameter = "virustotal.max_retry_wait", value = max_retry_wait
    ))
  }
  req <- req_retry(
    req,
    max_tries = getOption("virustotal.max_tries", 3),
    retry_on_failure = FALSE,
    # Retry-After is the server's number and can be an hour. Honor it, but
    # cap it: blocking an interactive session for 3600s to avoid raising a
    # rate-limit error the caller can already handle is not a good trade.
    after = function(resp) {
      ra <- suppressWarnings(resp_retry_after(resp))
      if (is.na(ra) || !is.finite(ra)) return(NA_real_)
      max(0, min(ra, max_retry_wait))
    }
  )
  req
}

vt_redirect_status <- c(301L, 302L, 303L, 307L, 308L)

vt_perform <- function(req, allow_redirect = FALSE) {
  authenticated <- !is.null(req$headers[["x-apikey"]])
  # httr2's token bucket allows a fifth request after 15 seconds. Use the
  # same rolling window for initial requests, retries and quota reporting.
  if (authenticated) {
    while ((delay <- quota_delay()) > 0) quota_sleep(delay)
  }
  attempts <- 0L
  max_tries <- req$policies$retry_max_tries %||% 1
  retry_after <- req$policies$retry_after %||% resp_retry_after
  req <- req_retry(
    req,
    max_tries = max_tries,
    after = function(resp) {
      delay <- retry_after(resp)
      # httr2 also calls this on the last attempt, when no retry will occur.
      if (!authenticated || attempts >= max_tries) return(delay)
      wait <- quota_delay()
      if (wait == 0) return(delay)
      max(wait, delay, na.rm = TRUE)
    },
    is_transient = function(resp) {
      if (authenticated) record_request()
      attempts <<- attempts + 1L
      resp_status(resp) %in% c(429, 503)
    }
  )
  # A transport failure (DNS, refused connection, timeout) is raised by httr2
  # as httr2_failure before any status handling runs. Re-raise it in the
  # package's own hierarchy so tryCatch(virustotal_error = ) means what the
  # documentation says it means.
  resp <- tryCatch(
    req_perform(req),
    httr2_failure = function(cnd) {
      stop(virustotal_error(
        message = paste("Could not reach VirusTotal:", conditionMessage(cnd))
      ))
    }
  )
  # Mocked responses bypass the retry callback but still need one log entry.
  if (authenticated && attempts == 0L) record_request()
  if (allow_redirect && resp_status(resp) %in% vt_redirect_status) return(resp)
  virustotal_check(resp)
  resp
}

# resp_body_string() aborts on a zero-length body, and fromJSON() aborts on
# anything that is not JSON -- both as raw httr2/jsonlite conditions carrying
# no status code. A 200 interstitial from a CDN during an incident is the
# realistic case.
vt_body_json <- function(resp) {
  # Force before the tryCatch below. Callers pass vt_perform(req), so `resp`
  # arrives as a promise: forcing it inside the tryCatch let that handler
  # swallow the virustotal_* condition the request itself raised, and the
  # next use of `resp` re-forced the promise and fired a second request.
  force(resp)
  txt <- tryCatch(resp_body_string(resp), error = function(e) "")
  if (!nzchar(trimws(txt))) {
    stop(virustotal_error(
      message = "VirusTotal returned an empty response body.",
      status_code = resp_status(resp),
      response = resp
    ))
  }
  tryCatch(
    fromJSON(txt, simplifyVector = FALSE),
    error = function(e) {
      stop(virustotal_error(
        message = paste(
          "VirusTotal returned a body that is not JSON:", conditionMessage(e)
        ),
        status_code = resp_status(resp),
        response = resp
      ))
    }
  )
}

# The ... that endpoints still accept reaches no HTTP call any more. Silently
# dropping it turns a typo -- get_file_comments(hash, cursors = "x") -- into a
# caller that paginates page one forever.
warn_ignored_dots <- function(...) {
  n <- ...length()
  if (n == 0) return(invisible(NULL))
  nms <- ...names()
  nms <- if (is.null(nms)) rep("<unnamed>", n) else ifelse(nzchar(nms), nms, "<unnamed>")
  warning(
    "Ignoring argument(s): ", paste(nms, collapse = ", "),
    ". Requests are configured with options(virustotal.*); see ?virustotal.",
    call. = FALSE
  )
  invisible(NULL)
}

#'
#' GET for the Current V3 API
#'
#' @param path  path to the specific API service url
#' @param query query list
#' @param key A character string containing the VirusTotal API key.
#'   Default: \code{vt_key()}, which reads \code{VIRUSTOTAL_API_KEY} and then
#'   the historical \code{VirustotalToken}.
#' @param \dots Ignored. Earlier versions forwarded these to
#'   \code{httr::GET}; configure requests with the package options instead
#'   (see \code{\link{virustotal}}).
#' @return list
#' @keywords internal

vt_get <- function(path, query = list(), key = vt_key(), ...) {
  warn_ignored_dots(...)
  req <- vt_request(path, key)
  if (length(query)) req <- req_url_query(req, !!!query)
  vt_body_json(vt_perform(req))
}


#'
#' POST for the Current V3 API
#'
#' @param path  path to the specific API service url
#' @param body request body (file upload or JSON data)
#' @param query query list
#' @param key A character string containing the VirusTotal API key.
#'   Default: \code{vt_key()}, which reads \code{VIRUSTOTAL_API_KEY} and then
#'   the historical \code{VirustotalToken}.
#' @param encode Body encoding. One of \code{"json"} (the default),
#'   \code{"form"} or \code{"multipart"}.
#' @param \dots Ignored. Earlier versions forwarded these to
#'   \code{httr::POST}; configure requests with the package options instead
#'   (see \code{\link{virustotal}}).
#' @return list
#' @keywords internal

vt_post <- function(path, body = NULL, query = list(), key = vt_key(),
                    encode = "json", ...) {
  warn_ignored_dots(...)
  req <- vt_request(path, key)
  if (length(query)) req <- req_url_query(req, !!!query)
  req <- if (is.null(body)) {
    req_method(req, "POST")
  } else {
    switch(encode,
      json = req_body_json(req, body),
      form = req_body_form(req, !!!body),
      multipart = req_body_multipart(req, !!!body),
      stop(virustotal_validation_error(
        message = "encode must be one of 'json', 'form', 'multipart'",
        parameter = "encode",
        value = encode
      ))
    )
  }
  vt_body_json(vt_perform(req))
}

#' GET a binary body from the V3 API
#'
#' For the download and sandbox-artifact endpoints, which return file
#' content rather than JSON. Performed in memory so an error body is never
#' written to a caller's output path.
#'
#' @param path Path below \code{/api/v3}.
#' @param key A character string containing the VirusTotal API key.
#' @return A raw vector.
#' @keywords internal
vt_get_raw <- function(path, key = vt_key(), ...) {
  warn_ignored_dots(...)
  req <- vt_request(path, key)
  for (hop in 0:10) {
    resp <- vt_perform(req, allow_redirect = hop < 10)
    if (!resp_status(resp) %in% vt_redirect_status) return(resp_body_raw(resp))

    location <- resp_header(resp, "Location")
    target <- if (test_string(location, min.chars = 1)) {
      tryCatch(
        curl::curl_parse_url(location, baseurl = req$url, decode = FALSE, params = FALSE),
        error = function(e) NULL
      )
    }
    if (!identical(target$scheme, "https") || !is.null(target$user) || !is.null(target$password)) {
      stop(virustotal_error("VirusTotal returned an invalid HTTPS download location."))
    }
    # The signed URL authorizes the download, including on subsequent redirects.
    req <- httr2::req_headers(req, `x-apikey` = NULL)
    req <- httr2::req_url(req, target$url)
  }
}

#' Request Response Verification
#'
#' Enhanced error checking with structured error classes
#'
#' @param resp An \code{httr2} response object
#' @return Invisible NULL on success, throws structured errors on failure
#' @family error handling
#' @keywords internal

virustotal_check <- function(resp) {
  status <- resp_status(resp)

  # 204 was the v2 API's out-of-quota signal; v3 uses 429. No v3 endpoint
  # this package calls returns 204, so keeping the branch is harmless and
  # protects anyone still probing v2 behavior. Revisit for removal.
  if (status == 204 || status == 429) {
    retry_after <- suppressWarnings(resp_retry_after(resp))
    if (is.na(retry_after) || !is.finite(retry_after)) retry_after <- 60
    retry_after <- max(0, retry_after)
    stop(virustotal_rate_limit_error(
      message = "VirusTotal rate limit exceeded.",
      retry_after = retry_after
    ))
  }

  if (status >= 200 && status < 300) return(invisible())

  if (status == 401 || status == 403) {
    message <- if (status == 403) {
      "Your account does not have permission for this operation."
    } else {
      "Authentication failed. Please check your API key."
    }
    stop(virustotal_auth_error(message, status_code = status, response = resp))
  }

  if (status == 404) {
    stop(virustotal_error(
      message = "Resource not found.",
      status_code = status,
      response = resp
    ))
  }

  if (status >= 500) {
    stop(virustotal_error(
      message = paste("VirusTotal server error:", status),
      status_code = status,
      response = resp
    ))
  }

  stop(virustotal_error(
    message = paste("HTTP request failed with status", status),
    status_code = status,
    response = resp
  ))
}

#' Return a VirusTotal v3 identifier for a URL or an existing ID
#'
#' The API identifies a URL by its unpadded URL-safe base64 encoding, i.e.
#' \code{base64.urlsafe_b64encode(url).strip("=")}. The standard base64
#' alphabet is not interchangeable: a \code{/} in the identifier would be read
#' as a path separator and the request would address no endpoint.
#'
#' @param url A character string containing the URL.
#' @return A character string containing the URL identifier.
#' @keywords internal
vt_url_id <- function(url) {
  if (!grepl("^https?://", url, ignore.case = TRUE)) return(url)
  chartr("+/", "-_", gsub("=+$", "", base64_encode(charToRaw(enc2utf8(url)))))
}
