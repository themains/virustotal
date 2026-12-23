#' Add a vote for an IP address
#'
#' @param ip IP address. Required.
#' @param verdict Either `harmless` or `malicious`.
#' @param \dots Additional arguments passed to \code{\link{vt_post}}.
#'
#' @return named list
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
#' post_ip_votes(ip = "64.233.160.0", verdict = "malicious")
#' }
post_ip_votes <- function(ip = NULL, verdict = NULL, ...) {
  ip <- sanitize_ip(ip)
  assert_character(verdict, len = 1, any.missing = FALSE, min.chars = 1)

  validate_verdict(verdict)

  vote_body <- list(
    data = list(
      type = "vote",
      attributes = list(verdict = verdict)
    )
  )

  res <- vt_post(
    path = paste0("ip_addresses/", ip, "/votes"),
    body = vote_body, ...
  )

  res
}
