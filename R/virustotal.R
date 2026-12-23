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
#' @importFrom checkmate assert_flag assert_character assert_count assert_file_exists assert_string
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
  http_request <- request(vt_base_url)
  http_request <- req_url_path(http_request, url_parse(vt_base_url)$path, path)
  http_request <- req_headers_redacted(http_request, `x-apikey` = key)
  # curl forwards custom headers on redirects. Only binary GETs follow a signed link.
  http_request <- httr2::req_options(http_request, followlocation = FALSE)
  http_request <- req_user_agent(http_request, paste0(
    "virustotal-r/", packageVersion("virustotal"),
    " (https://github.com/themains/virustotal)"
  ))
  http_request <- req_timeout(http_request, getOption("virustotal.timeout", 60))
  # Status handling stays ours: virustotal_check() turns failures into the
  # package's condition classes, so httr2's own conversion is switched off.
  # req_retry() still honors 429/503 and Retry-After before we ever see the
  # response; its transience logic is independent of is_error.
  http_request <- req_error(http_request, is_error = function(response) FALSE)
  max_retry_wait <- getOption("virustotal.max_retry_wait", 60)
  if (!test_number(max_retry_wait, lower = 0, finite = TRUE)) {
    stop(virustotal_validation_error(
      message = "virustotal.max_retry_wait must be a finite non-negative number",
      parameter = "virustotal.max_retry_wait", value = max_retry_wait
    ))
  }
  http_request <- req_retry(
    http_request,
    max_tries = getOption("virustotal.max_tries", 3),
    retry_on_failure = FALSE,
    # Retry-After is the server's number and can be an hour. Honor it, but
    # cap it: blocking an interactive session for 3600s to avoid raising a
    # rate-limit error the caller can already handle is not a good trade.
    after = function(response) {
      retry_delay <- suppressWarnings(resp_retry_after(response))
      if (is.na(retry_delay) || !is.finite(retry_delay)) return(NA_real_)
      max(0, min(retry_delay, max_retry_wait))
    }
  )
  http_request
}

vt_redirect_status <- c(301L, 302L, 303L, 307L, 308L)

vt_perform <- function(http_request, allow_redirect = FALSE) {
  authenticated <- !is.null(http_request$headers[["x-apikey"]])
  # httr2's token bucket allows a fifth request after 15 seconds. Use the
  # same rolling window for initial requests, retries and quota reporting.
  if (authenticated) {
    while ((delay <- quota_delay()) > 0) quota_sleep(delay)
  }
  attempts <- 0L
  max_tries <- http_request$policies$retry_max_tries %||% 1
  retry_after <- http_request$policies$retry_after %||% resp_retry_after
  http_request <- req_retry(
    http_request,
    max_tries = max_tries,
    after = function(response) {
      delay <- retry_after(response)
      # httr2 also calls this on the last attempt, when no retry will occur.
      if (!authenticated || attempts >= max_tries) return(delay)
      wait <- quota_delay()
      if (wait == 0) return(delay)
      max(wait, delay, na.rm = TRUE)
    },
    is_transient = function(response) {
      if (authenticated) record_request(retry = attempts > 0L)
      attempts <<- attempts + 1L
      resp_status(response) %in% c(429, 503)
    }
  )
  # A transport failure (DNS, refused connection, timeout) is raised by httr2
  # as httr2_failure before any status handling runs. Re-raise it in the
  # package's own hierarchy so tryCatch(virustotal_error = ) means what the
  # documentation says it means.
  response <- tryCatch(
    req_perform(http_request),
    httr2_failure = function(cnd) {
      stop(virustotal_error(
        message = paste("Could not reach VirusTotal:", conditionMessage(cnd))
      ))
    }
  )
  # Mocked responses bypass the retry callback but still need one log entry.
  if (authenticated && attempts == 0L) record_request()
  if (allow_redirect && resp_status(response) %in% vt_redirect_status) return(response)
  virustotal_check(response)
  response
}

# resp_body_string() aborts on a zero-length body, and fromJSON() aborts on
# anything that is not JSON -- both as raw httr2/jsonlite conditions carrying
# no status code. A 200 interstitial from a CDN during an incident is the
# realistic case.
vt_body_json <- function(response) {
  # Force before the tryCatch below. Callers pass vt_perform(http_request), so `response`
  # arrives as a promise: forcing it inside the tryCatch let that handler
  # swallow the virustotal_* condition the request itself raised, and the
  # next use of `response` re-forced the promise and fired a second request.
  force(response)
  response_text <- tryCatch(resp_body_string(response), error = function(e) "")
  if (!nzchar(trimws(response_text))) {
    stop(virustotal_error(
      message = "VirusTotal returned an empty response body.",
      status_code = resp_status(response),
      response = response
    ))
  }
  tryCatch(
    fromJSON(response_text, simplifyVector = FALSE),
    error = function(e) {
      stop(virustotal_error(
        message = paste(
          "VirusTotal returned a body that is not JSON:", conditionMessage(e)
        ),
        status_code = resp_status(response),
        response = response
      ))
    }
  )
}

# The ... that endpoints still accept reaches no HTTP call any more. Silently
# dropping it turns a typo -- get_file_comments(hash, cursors = "x") -- into a
# caller that paginates page one forever.
warn_ignored_dots <- function(...) {
  argument_count <- ...length()
  if (argument_count == 0) return(invisible(NULL))
  argument_names <- ...names()
  if (is.null(argument_names)) {
    argument_names <- rep("<unnamed>", argument_count)
  } else {
    argument_names[!nzchar(argument_names)] <- "<unnamed>"
  }
  warning(
    "Ignoring argument(s): ", paste(argument_names, collapse = ", "),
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
  http_request <- vt_request(path, key)
  if (length(query)) http_request <- req_url_query(http_request, !!!query)
  vt_body_json(vt_perform(http_request))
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
  http_request <- vt_request(path, key)
  if (length(query)) http_request <- req_url_query(http_request, !!!query)
  http_request <- if (is.null(body)) {
    req_method(http_request, "POST")
  } else {
    if (!test_string(encode) || !encode %in% c("json", "form", "multipart")) {
      stop(virustotal_validation_error(
        message = "encode must be one of 'json', 'form', 'multipart'",
        parameter = "encode",
        value = encode
      ))
    }
    switch(encode,
      json = req_body_json(http_request, body),
      form = req_body_form(http_request, !!!body),
      multipart = req_body_multipart(http_request, !!!body)
    )
  }
  vt_body_json(vt_perform(http_request))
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
  http_request <- vt_request(path, key)
  for (hop in 0:10) {
    response <- vt_perform(http_request, allow_redirect = hop < 10)
    if (!resp_status(response) %in% vt_redirect_status) return(resp_body_raw(response))

    location <- resp_header(response, "Location")
    target <- if (test_string(location, min.chars = 1)) {
      tryCatch(
        # Rebuilding a signed URL with url_build() can decode %2F and rewrite +.
        curl::curl_parse_url(location, baseurl = http_request$url, decode = FALSE, params = FALSE),
        error = function(e) NULL
      )
    }
    if (!identical(target$scheme, "https") || !is.null(target$user) || !is.null(target$password)) {
      stop(virustotal_error("VirusTotal returned an invalid HTTPS download location."))
    }
    # The signed URL authorizes the download, including on subsequent redirects.
    http_request <- httr2::req_headers(http_request, `x-apikey` = NULL)
    http_request <- httr2::req_url(http_request, target$url)
  }
}

#' Request Response Verification
#'
#' Enhanced error checking with structured error classes
#'
#' @param response An \code{httr2} response object
#' @return Invisible NULL on success, throws structured errors on failure
#' @family error handling
#' @keywords internal

virustotal_check <- function(response) {
  status <- resp_status(response)

  # 204 was the v2 API's out-of-quota signal; v3 uses 429. No v3 endpoint
  # this package calls returns 204, so keeping the branch is harmless and
  # protects anyone still probing v2 behavior. Revisit for removal.
  if (status == 204 || status == 429) {
    retry_after <- suppressWarnings(resp_retry_after(response))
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
    stop(virustotal_auth_error(message, status_code = status, response = response))
  }

  if (status == 404) {
    stop(virustotal_error(
      message = "Resource not found.",
      status_code = status,
      response = response
    ))
  }

  if (status >= 500) {
    stop(virustotal_error(
      message = paste("VirusTotal server error:", status),
      status_code = status,
      response = response
    ))
  }

  stop(virustotal_error(
    message = paste("HTTP request failed with status", status),
    status_code = status,
    response = response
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
