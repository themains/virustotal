#' Retrieve related object IDs for an Internet domain
#'
#' @inheritParams domain_report
#' @param limit Maximum number of results (positive integer). VirusTotal defaults to 10.
#' @param cursor Continuation token for the next page. Omit for the first page.
#' @param relationship A VirusTotal relationship name (defaults to `subdomains` in R).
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
#' get_domain_relationship("https://www.google.com")
#' get_domain_relationship("https://www.example.com") # Domain not found
#' }
get_domain_relationship <- function(domain = NULL, relationship = "subdomains",
                                    limit = NULL, cursor = NULL, ...) {
  domain <- sanitize_domain(domain)
  validate_relationship(relationship)

  res <- vt_get(
    path = paste0("domains/", domain, "/relationships/", relationship),
    query = page_query(limit, cursor), ...
  )

  res
}
