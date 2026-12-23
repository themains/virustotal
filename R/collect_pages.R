#' Read and resume VirusTotal collections
#'
#' By default a call reads one page. Set `max_results` to collect a total
#' number of rows or `Inf` to follow all cursors. `limit` sets the page size.
#' Collection requests at most the remaining number of rows on each page.
#' The result has `pages_read` and `next_cursor` attributes. Pass a non-NULL
#' cursor back to the same function to resume. Retries may cost extra requests.
#'
#' @param max_results Positive total row limit, `Inf` for all, or NULL for one page.
#' @param simplify Return a data frame. Comments include text and votes,
#'   votes include verdicts, relationships include object IDs and types,
#'   and sandbox reports retain nested attributes in a list column.
#' @name pagination
#' @examples
#' \dontrun{
#' comments <- get_domain_comments("example.org", max_results = 20, simplify = TRUE)
#' cursor <- attr(comments, "next_cursor")
#' if (!is.null(cursor)) get_domain_comments("example.org", cursor = cursor)
#' }
NULL

collect_pages <- function(path, kind, limit, cursor, max_results, simplify, ..., filter = NULL) {
  assert_flag(simplify)
  if (!identical(max_results, Inf)) {
    assert_count(max_results, positive = TRUE, null.ok = TRUE, tol = 0)
  }
  query <- page_query(limit, cursor)
  if (!is.null(filter)) query$filter <- filter
  remaining <- max_results %||% Inf
  pages <- list()
  requested <- character()
  repeat {
    if (!is.null(query$cursor)) {
      if (query$cursor %in% requested) {
        stop(virustotal_error("VirusTotal returned a repeated cursor. Stopping pagination."))
      }
      requested <- c(requested, query$cursor)
    }
    if (is.finite(remaining)) query$limit <- min(limit %||% 10L, remaining)
    page <- vt_get(path = path, query = query, ...)
    if (!length(pages)) response <- page
    items <- page$data %||% list()
    # A one-to-one relationship returns a descriptor instead of an array.
    if (all(c("type", "id") %in% names(items))) items <- list(items)
    if (length(items) > remaining) {
      stop(virustotal_error("VirusTotal returned more rows than requested. Cannot resume safely."))
    }
    pages[[length(pages) + 1L]] <- items
    remaining <- remaining - length(items)
    cursor <- page$meta$cursor
    if (is.null(max_results) || remaining == 0 || is.null(cursor) || identical(cursor, "")) break
    assert_string(cursor, min.chars = 1)
    query$cursor <- cursor
  }
  if (length(pages) > 1L) {
    items <- do.call(c, pages)
    response$data <- items
    response$meta$cursor <- cursor
    response$links[["next"]] <- page$links[["next"]]
  }
  result <- if (simplify) collection_rows(items, kind) else response
  attr(result, "pages_read") <- length(pages)
  if (!identical(cursor, "")) attr(result, "next_cursor") <- cursor
  result
}

collection_rows <- function(items, kind) {
  rows <- data.frame(id = text_field(items, "id"), type = text_field(items, "type"))
  fields <- lapply(items, "[[", "attributes")
  if (kind %in% c("comments", "votes")) {
    dates <- vapply(fields, function(item) item$date %||% NA_real_, numeric(1))
    rows$date <- as.POSIXct(dates, origin = "1970-01-01", tz = "UTC")
  }
  if (kind == "comments") {
    rows$text <- text_field(fields, "text")
    for (vote in c("positive", "negative", "abuse")) {
      rows[[vote]] <- vapply(fields, function(item) item$votes[[vote]] %||% NA_real_, numeric(1))
    }
  } else if (kind == "votes") {
    rows$verdict <- text_field(fields, "verdict")
    rows$value <- vapply(fields, function(item) item$value %||% NA_real_, numeric(1))
  } else if (kind == "behaviors") {
    rows$attributes <- I(fields)
  }
  rows
}
