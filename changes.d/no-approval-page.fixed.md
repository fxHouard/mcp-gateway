- Without `approvals.page.client_id`, the gateway answers `/approvals/`
  and `/console/` with a 404 that says the approval page is not set up
  and how to set it up, not a bare "404 page not found"; `setup http`
  and the doctor show the approval page as skipped, with the same hint
  (#552).
