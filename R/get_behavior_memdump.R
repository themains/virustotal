#' Get Behavior Memory Dump
#'
#' Retrieves the memory dump file from a sandbox analysis.
#'
#' @param sandbox_id Sandbox report ID (character string). Required.
#' @param output_path Local path to save the memory dump file. Optional.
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
#' memdump <- get_behavior_memdump(sandbox_id = 'hash_sandboxname')
#' get_behavior_memdump(
#'   sandbox_id = 'hash_sandboxname',
#'   output_path = '/tmp/memory.dmp'
#' )
#' }
get_behavior_memdump <- function(sandbox_id = NULL, output_path = NULL, ...) {
  download_behavior_artifact(sandbox_id, "memdump", output_path, ...)
}
