#' Get File Scan Report
#'
#' Retrieves detailed analysis results for a file from VirusTotal using the v3 API.
#'
#' @param hash File hash (MD5, SHA1, or SHA256). For analysis IDs returned
#'   by scans, use \code{\link{get_analysis}}.
#' @param key API key for this request. Defaults to the configured key.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}
#'
#' @return A \code{virustotal_file_report} object containing file analysis results
#'   including antivirus scans, file metadata, and threat detection information
#'
#' @export
#' @family file operations
#'
#' @references \url{https://docs.virustotal.com/reference/files}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{scan_file}} for submitting files
#'
#' @examples \dontrun{
#' # Set API key first
#' set_key('your_api_key_here')
#'
#' # Get file report using hash
#' report <- file_report(hash = '99017f6eebbac24f351415dd410d522d')
#' print(report)
#' summary(report)
#'
#' # Work with the rich nested structure returned by v3 API
#' print(report$data$attributes$last_analysis_stats)
#' }
file_report <- function(hash = NULL, ..., key = vt_key()) {
  validate_hash(hash)

  tryCatch(
    {
      res <- vt_get(path = paste0("files/", hash), key = key, ...)

      # Return structured response
      virustotal_file_report(res)
    },
    error = function(e) {
      if (!inherits(e, "virustotal_error")) {
        stop(virustotal_error(
          message = paste("Failed to retrieve file report:", e$message),
          response = NULL
        ))
      }
      stop(e)
    }
  )
}
