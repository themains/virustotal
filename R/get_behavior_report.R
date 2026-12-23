#' Get Behavior Report
#'
#' Retrieves a specific behavior report from a sandbox analysis.
#'
#' @param sandbox_id Sandbox report ID (character string). Required.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return list containing detailed behavior report from the sandbox
#'
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{get_file_behaviors}} for listing all behavior reports
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' get_behavior_report(sandbox_id = 'hash_sandboxname')
#' }
get_behavior_report <- function(sandbox_id = NULL, ...) {
  assert_character(sandbox_id, len = 1, any.missing = FALSE, min.chars = 1)

  res <- vt_get(path = behavior_report_path(sandbox_id), ...)

  res
}

# VirusTotal uses British spelling in its API paths.
behavior_report_path <- function(sandbox_id) {
  paste0("file_behaviours/", sandbox_id)
}

download_behavior_artifact <- function(sandbox_id, suffix, output_path, label, ...) {
  assert_character(sandbox_id, len = 1, any.missing = FALSE, min.chars = 1)
  path <- paste(behavior_report_path(sandbox_id), suffix, sep = "/")
  download_bytes(path, output_path, paste(label, "saved to:"), ...)
}
