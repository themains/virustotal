#' Get Behavior EVTX File
#'
#' Retrieves the EVTX (Windows Event Log) file from a sandbox analysis.
#'
#' @param sandbox_id Sandbox report ID (character string). Required.
#' @param output_path Local path to save the EVTX file. Optional.
#' @param \dots Pass `key` to override the configured API key. Other arguments are ignored.
#'   Configure requests with the package options
#'   instead (see \code{\link{virustotal}}).
#'
#' @return A raw vector when `output_path` is omitted. Otherwise, the supplied
#'   path, returned invisibly after writing the file.
#'
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{get_behavior_report}} for JSON report
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' evtx <- get_behavior_evtx(sandbox_id = 'hash_sandboxname')
#' get_behavior_evtx(
#'   sandbox_id = 'hash_sandboxname',
#'   output_path = '/tmp/events.evtx'
#' )
#' }
get_behavior_evtx <- function(sandbox_id = NULL, output_path = NULL, ...) {
  download_behavior_artifact(sandbox_id, "evtx", output_path, ...)
}
