# The inputs that say how Security Command Center is activated where the connector reads, and the
# value the worker job is given. Every run is a plan of a new install, which sends Google no request;
# these tests run without network access, so none can be made.

provider "google" {
  # Never presented to Google: planning new resources makes no request.
  access_token = "plan-only"
}


variables {
  api_url          = "https://acme.api.complytrain.net"
  producer_code    = "gcp-prod"
  enrollment_token = "ctet_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  project_id       = "acme-security"
  region           = "europe-west3"
}

run "listed_projects_must_say_how_scc_is_activated" {
  command = plan

  variables {
    project_ids = ["acme-prod"]
  }

  expect_failures = [var.scc_activation]
}

run "project_activation_is_refused_with_an_organization" {
  command = plan

  variables {
    organization_id = "595779152576"
    project_ids     = ["acme-prod"]
    scc_activation  = "project"
  }

  expect_failures = [var.scc_activation]
}

run "project_activation_is_refused_with_folders" {
  command = plan

  variables {
    folder_ids     = ["111"]
    scc_activation = "project"
  }

  expect_failures = [var.scc_activation]
}

run "scc_activation_takes_only_organization_or_project" {
  command = plan

  variables {
    project_ids    = ["acme-prod"]
    scc_activation = "folder"
  }

  expect_failures = [var.scc_activation]
}

run "standard_legacy_applies_only_to_a_project_activation" {
  command = plan

  variables {
    organization_id            = "595779152576"
    parent_has_standard_legacy = true
  }

  expect_failures = [var.parent_has_standard_legacy]
}

run "listed_projects_with_a_project_activation_and_standard_legacy_plan" {
  command = plan

  variables {
    project_ids                = ["acme-prod"]
    scc_activation             = "project"
    parent_has_standard_legacy = true
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["SCC_ACTIVATION"] == "project"
    error_message = "The worker must be told of the declared project-level activation."
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["PARENT_HAS_STANDARD_LEGACY"] == "true"
    error_message = "The worker must be told that the parent organisation has Standard-legacy."
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["SCOPE_ORGANIZATION_ID"] == ""
    error_message = "An install without organization_id must give the worker an empty organisation."
  }
}

run "an_organization_install_reads_an_organization_activation" {
  command = plan

  variables {
    organization_id = "595779152576"
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["SCC_ACTIVATION"] == "organization"
    error_message = "An install that names the organisation must read an organization-level activation."
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["PARENT_HAS_STANDARD_LEGACY"] == "false"
    error_message = "Standard-legacy must not be assumed."
  }
}

run "a_folder_install_reads_an_organization_activation" {
  command = plan

  variables {
    folder_ids = ["111"]
  }

  assert {
    condition     = { for e in google_cloud_run_v2_job.worker.template[0].template[0].containers[0].env : e.name => e.value }["SCC_ACTIVATION"] == "organization"
    error_message = "An install that names folders must read an organization-level activation."
  }
}
