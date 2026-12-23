#' Submit a file for scanning
#'
#' Uploads a file to VirusTotal for malware analysis using the v3 API.
#' Files larger than 32 MiB use a single-use upload URL; the maximum accepted
#' size is 650 MiB (one MiB is \eqn{1024^2} bytes). The final upload to a
#' single-use URL is not automatically retried. Retrieve the returned analysis
#' ID with \code{\link{get_analysis}}.
#'
#' @param file_path Required; Path to the file to be scanned
#' @param \dots Additional arguments passed to \code{\link{vt_post}}
#'
#' @return A \code{virustotal_file_scan} object with analysis ID and links
#'
#' @export
#' @family scanning functions
#'
#' @references \url{https://docs.virustotal.com/reference/files-scan}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{file_report}} for retrieving scan results
#'
#' @examples \dontrun{
#' # Set API key first
#' set_key('your_api_key_here')
#'
#' # Scan a file
#' result <- scan_file(file_path = 'suspicious_file.exe')
#' print(result)
#' }
scan_file <- function(file_path, ...) {
  # Input validation using checkmate
  assert_character(file_path, len = 1, any.missing = FALSE)
  assert_file_exists(file_path, access = "r")

  file_size <- file.info(file_path)$size
  if (file_size > 650 * 1024 * 1024) {
    stop(virustotal_validation_error(
      message = "File size exceeds the 650 MiB upload limit",
      parameter = "file_path",
      value = file_size
    ))
  }

  tryCatch(
    {
      if (file_size > 32 * 1024^2) {
        upload <- get_file_upload_url(...)
        url <- if (is.list(upload)) upload$data else NULL
        response <- vt_upload_file(file_path, url, ...)
      } else {
        response <- vt_post(
          path = "files",
          body = list(file = form_file(file_path)),
          encode = "multipart",
          ...
        )
      }

      virustotal_file_scan(response)
    },
    error = function(e) {
      if (!inherits(e, "virustotal_error")) {
        stop(virustotal_error(
          message = paste("Failed to upload file:", e$message),
          response = NULL
        ))
      }
      stop(e)
    }
  )
}

vt_upload_file <- function(file_path, url, key = vt_key(), ...) {
  parsed <- if (test_string(url, min.chars = 1)) {
    tryCatch(url_parse(url), error = function(e) NULL)
  }
  origin <- url_parse(vt_base_url)
  same_host <- identical(tolower(parsed$hostname), tolower(origin$hostname))
  if (identical(parsed$scheme, "http") && same_host) {
    url <- httr2::url_modify(url, scheme = "https")
    parsed <- url_parse(url)
  }
  if (is.null(parsed) || !identical(parsed$scheme, "https") ||
        !test_string(parsed$hostname, min.chars = 1) ||
        !is.null(parsed$username) || !is.null(parsed$password) ||
        !is.null(parsed$fragment)) {
    stop(virustotal_error("VirusTotal returned an invalid HTTPS upload URL."))
  }

  if (!same_host || !identical(parsed$port %||% "443", origin$port %||% "443")) {
    stop(virustotal_error("The upload URL must use the VirusTotal API origin."))
  }

  http_request <- httr2::req_url(vt_request("files", key), url)
  http_request <- req_body_multipart(http_request, file = form_file(file_path))
  http_request <- req_retry(http_request, max_tries = 1)
  vt_body_json(vt_perform(http_request))
}
