# The updater: a worker pool and a service account of its own, because containers that share an
# account share its rights, and the agent must not be able to replace its own image.
# None of this exists when updater_image is left out.

locals {
  updater = var.updater_image == null ? 0 : 1

  # the pools it may update, and the accounts it runs them as
  updated = var.updater_image == null ? {} : {
    agent   = { pool = google_cloud_run_v2_worker_pool.agent, account = google_service_account.agent }
    updater = { pool = google_cloud_run_v2_worker_pool.updater[0], account = google_service_account.updater[0] }
  }
}

resource "google_service_account" "updater" {
  count      = local.updater
  project    = var.project
  account_id = "ares-updater"
  depends_on = [google_project_service.used]
}

resource "google_storage_bucket_iam_member" "updater" {
  count  = local.updater
  bucket = google_storage_bucket.data.name
  role   = "roles/storage.objectViewer"
  member = google_service_account.updater[0].member
}

# the images and their signatures
resource "google_artifact_registry_repository_iam_member" "updater" {
  count      = local.updater
  project    = var.project
  location   = var.region
  repository = google_artifact_registry_repository.docker_hub.name
  role       = "roles/artifactregistry.reader"
  member     = google_service_account.updater[0].member
}

resource "google_cloud_run_v2_worker_pool" "updater" {
  count               = local.updater
  project             = var.project
  location            = var.region
  name                = "ares-updater"
  deletion_protection = false

  scaling {
    manual_instance_count = 1
  }

  template {
    service_account = google_service_account.updater[0].email

    containers {
      image = "${local.hub}/${trimprefix(var.updater_image, "docker.io/")}"
      resources {
        limits = { cpu = "1", memory = "512Mi" }
      }
      volume_mounts {
        name       = "data"
        mount_path = "/data"
      }
    }

    volumes {
      name = "data"
      gcs {
        bucket    = google_storage_bucket.data.name
        read_only = true
      }
    }
  }

  lifecycle {
    # it moves itself too
    ignore_changes       = [template[0].containers[0].image, client, client_version]
    replace_triggered_by = [terraform_data.updater_image]
  }

  depends_on = [google_storage_bucket_iam_member.updater]
}

resource "terraform_data" "updater_image" {
  input = var.updater_image
}

resource "google_cloud_run_v2_worker_pool_iam_member" "updater" {
  for_each = local.updated
  project  = var.project
  location = var.region
  name     = each.value.pool.name
  role     = "roles/run.developer"
  member   = google_service_account.updater[0].member

  lifecycle {
    # a replaced pool comes back under the same name, without the grant
    replace_triggered_by = [terraform_data.agent_image, terraform_data.updater_image]
  }
}

resource "google_service_account_iam_member" "updater" {
  for_each           = local.updated
  service_account_id = each.value.account.name
  role               = "roles/iam.serviceAccountUser"
  member             = google_service_account.updater[0].member
}
