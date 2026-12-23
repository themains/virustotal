#' Retrieve a saved submission, operation, or comment
#'
#' Use the identifier supplied by VirusTotal for that object. A submission
#' describes the submitted item. An operation tracks a long-running task.
#' For scan results use [get_analysis()] with the analysis ID.
#' @param id VirusTotal object identifier, a single path segment.
#' @param ... Additional arguments passed to the request, including `key`.
#' @return A list containing the requested object under `data`.
#' @references <https://docs.virustotal.com/reference/get-submission>,
#'   <https://docs.virustotal.com/reference/get-operations-id>,
#'   <https://docs.virustotal.com/reference/get-comment>
#' @export
get_submission <- function(id, ...) {
  get_object("submission", id, ...)
}

#' @rdname get_submission
#' @export
get_operation <- function(id, ...) {
  get_object("operations", id, ...)
}

#' @rdname get_submission
#' @export
get_comment <- function(id, ...) {
  get_object("comments", id, ...)
}

get_object <- function(resource, id, ...) {
  assert_string(id, min.chars = 1)
  if (id %in% c(".", "..") || grepl("[^A-Za-z0-9._=~-]", id)) {
    stop(virustotal_validation_error("Expected a single object identifier.", "id", id))
  }
  vt_get(path = paste0(resource, "/", id), ...)
}

#' Retrieve popular threat categories
#'
#' @param ... Additional arguments passed to the request, including `key`.
#' @return The category list returned by VirusTotal.
#' @references <https://docs.virustotal.com/reference/get-popular-threat-categories>
#' @export
get_threat_categories <- function(...) {
  vt_get("popular_threat_categories", ...)
}

#' Read recent community comments
#'
#' @param filter Optional comment filter, for example `"tag:malware"`.
#' @param limit Maximum number of comments per page.
#' @param cursor Continuation token from the previous page.
#' @param ... Additional arguments passed to the request, including `key`.
#' @inheritParams pagination
#' @return A list or a data frame with one row per comment. See [pagination].
#' @references <https://docs.virustotal.com/reference/get-comments>
#' @export
get_comments <- function(filter = NULL, limit = NULL, cursor = NULL, ...,
                         max_results = NULL, simplify = FALSE) {
  assert_string(filter, min.chars = 1, null.ok = TRUE)
  collect_pages("comments", "comments", limit, cursor, max_results, simplify, ...,
                filter = filter)
}
