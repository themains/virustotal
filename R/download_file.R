#' Download a file from VirusTotal
#'
#' @param hash File hash (MD5, SHA1, or SHA256)
#' @param output_path Local path to save the downloaded file. Optional.
#' @param \dots Pass `key` to override the configured API key. Other arguments are ignored.
#'   Configure requests with the package options
#'   instead (see \code{\link{virustotal}}).
#'
#' @return A raw vector when `output_path` is omitted. Otherwise, a string
#'   confirming where the file was saved.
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
#' download_file(
#'   hash = '99017f6eebbac24f351415dd410d522d',
#'   output_path = '/tmp/downloaded_file'
#' )
#' }
download_file <- function(hash = NULL, output_path = NULL, ...) {
  assert_character(hash, len = 1, any.missing = FALSE, min.chars = 1)

  path <- paste0("files/", hash, "/download")
  download_bytes(path, output_path, "File downloaded to:", ...)
}

download_bytes <- function(path, output_path, confirmation, ...) {
  assert_string(output_path, min.chars = 1, null.ok = TRUE)
  content <- vt_get_raw(path, ...)
  if (is.null(output_path)) return(content)

  writeBin(content, output_path)
  paste(confirmation, output_path)
}
