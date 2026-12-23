#' Retrieve comments for an Internet domain
#'
#'
#' @inheritParams domain_report
#' @param limit Page size (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param \dots Additional arguments passed to \code{\link{vt_get}}.
#'
#' @inheritParams pagination
#' @return A response list or, with `simplify = TRUE`, a data frame.
#'   See [pagination] for row limits and resuming.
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
#' get_domain_comments("http://www.google.com")
#' get_domain_comments("https://www.example.com") # Domain not found
#' }
get_domain_comments <- function(domain = NULL, limit = NULL, cursor = NULL, ...,
                                max_results = NULL, simplify = FALSE) {
  domain <- sanitize_domain(domain)

  collect_pages(
    path = paste0("domains/", domain, "/comments"),
    kind = "comments", limit, cursor, max_results, simplify, ...
  )
}
