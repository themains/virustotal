#' Add a vote for a hostname or domain
#'
#' @inheritParams domain_report
#' @param verdict Either `harmless` or `malicious`.
#' @param \dots Additional arguments passed to \code{\link{vt_post}}.
#'
#' @return named list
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
#' post_domain_votes("http://google.com", verdict = "malicious")
#' }
post_domain_votes <- function(domain = NULL, verdict = NULL, ...) {
  domain <- sanitize_domain(domain)
  assert_character(verdict, len = 1, any.missing = FALSE, min.chars = 1)

  validate_verdict(verdict)

  vote_body <- list(
    data = list(
      type = "vote",
      attributes = list(verdict = verdict)
    )
  )

  res <- vt_post(
    path = paste0("domains/", domain, "/votes"),
    body = vote_body, ...
  )

  res
}
