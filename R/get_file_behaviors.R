#' Get File Behaviors
#'
#' Retrieves all behavior reports for a file from various sandboxes.
#'
#' @param hash File hash (MD5, SHA1, or SHA256). Required.
#' @param limit Maximum number of results (positive integer). Omit to use the API default.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return list containing behavior reports from various sandboxes
#'
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key,
#'   \code{\link{get_file_behavior_summary}} for summary,
#'   \code{\link{get_behavior_report}} for individual sandbox reports
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' get_file_behaviors(hash = '99017f6eebbac24f351415dd410d522d')
#' get_file_behaviors(hash = '99017f6eebbac24f351415dd410d522d', limit = 5)
#' }
get_file_behaviors <- function(hash = NULL, limit = NULL, cursor = NULL, ...) {
  assert_character(hash, len = 1, any.missing = FALSE, min.chars = 1)

  res <- vt_get(
    path = paste0("files/", hash, "/behaviours"),
    query = page_query(limit, cursor),
    ...
  )

  res
}
