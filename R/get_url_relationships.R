#' Retrieve relationships for a URL
#'
#' @param url_id URL or URL ID from VirusTotal
#' @param relationship A VirusTotal relationship name such as `graphs`.
#' @param limit Maximum number of results (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @return A list containing the IDs and types of the related objects.
#'
#' @export
#'
#' @references \url{https://docs.virustotal.com/reference}
#'
#' @seealso \code{\link{set_key}} for setting the API key
#'
#' @examples \dontrun{
#'
#' # Before calling the function, set the API key using set_key('api_key_here')
#'
#' get_url_relationships(
#'   url_id = 'http://www.google.com',
#'   relationship = 'communicating_files'
#' )
#' }
get_url_relationships <- function(url_id = NULL, relationship = NULL,
                                  limit = NULL, cursor = NULL, ...) {
  assert_url_input(url_id)
  validate_relationship(relationship)

  url_id <- vt_url_id(url_id)

  path <- paste0("urls/", url_id, "/relationships/", relationship)
  res <- vt_get(
    path = path,
    query = page_query(limit, cursor), ...
  )

  res
}
