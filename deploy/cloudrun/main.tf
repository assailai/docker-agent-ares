# The Ares agent on Google Cloud Run: what the README's Option E creates, as a Terraform module.
# Used from there, under "With Terraform".

terraform {
  required_version = ">= 1.4"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 7.4"
    }
  }
}

locals {
  hub = "${var.region}-docker.pkg.dev/${var.project}/${google_artifact_registry_repository.docker_hub.repository_id}"
}

resource "google_project_service" "used" {
  for_each = toset([
    "artifactregistry.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
  ])
  project            = var.project
  service            = each.key
  disable_on_destroy = false # something else in the project may use it
}

# Cloud Run reaches Docker Hub through a shared mirror that often refuses all but popular images
resource "google_artifact_registry_repository" "docker_hub" {
  project       = var.project
  location      = var.region
  repository_id = "ares-docker-hub"
  format        = "DOCKER"
  mode          = "REMOTE_REPOSITORY"
  remote_repository_config {
    docker_repository {
      public_repository = "DOCKER_HUB"
    }
  }
  depends_on = [google_project_service.used]
}

resource "google_service_account" "agent" {
  project    = var.project
  account_id = "ares-agent"
  depends_on = [google_project_service.used]
}

resource "google_secret_manager_secret" "token" {
  project   = var.project
  secret_id = "ares-agent-token"
  replication {
    auto {}
  }
  depends_on = [google_project_service.used]
}

resource "google_secret_manager_secret_version" "token" {
  secret      = google_secret_manager_secret.token.id
  secret_data = var.token
}

resource "google_secret_manager_secret_iam_member" "agent" {
  project   = var.project
  secret_id = google_secret_manager_secret.token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.agent.member
}

# the agent's /data: its login, and what the updater reads
resource "google_storage_bucket" "data" {
  project                     = var.project
  name                        = "${var.project}-ares-agent"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  soft_delete_policy {
    retention_duration_seconds = 0
  }
  depends_on = [google_project_service.used]
}

resource "google_storage_bucket_iam_member" "agent" {
  bucket = google_storage_bucket.data.name
  role   = "roles/storage.objectUser"
  member = google_service_account.agent.member
}

# Google lets everybody who can view the project read a new bucket. Nobody, for this one.
resource "google_storage_bucket_iam_binding" "no_viewers" {
  bucket  = google_storage_bucket.data.name
  role    = "roles/storage.legacyObjectReader"
  members = []
}

resource "google_cloud_run_v2_worker_pool" "agent" {
  project             = var.project
  location            = var.region
  name                = "ares-agent"
  deletion_protection = false

  scaling {
    manual_instance_count = 1 # two would be two agents sharing one identity
  }

  template {
    service_account = google_service_account.agent.email

    containers {
      image = "${local.hub}/${trimprefix(var.agent_image, "docker.io/")}"
      resources {
        limits = { cpu = "1", memory = "512Mi" }
      }
      env {
        name = "ARES_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.token.secret_id
            version = google_secret_manager_secret_version.token.version
          }
        }
      }
      dynamic "env" {
        for_each = var.settings
        content {
          name  = env.key
          value = env.value
        }
      }
      volume_mounts {
        name       = "data"
        mount_path = "/data"
      }
    }

    volumes {
      name = "data"
      gcs {
        bucket        = google_storage_bucket.data.name
        mount_options = ["uid=10001", "gid=10001"] # the user the image runs as
      }
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = var.network
        subnetwork = var.subnet
      }
    }
  }

  lifecycle {
    # the updater moves the image, and Terraform must not move it back; but do follow agent_image
    # when it is changed here
    ignore_changes       = [template[0].containers[0].image, client, client_version]
    replace_triggered_by = [terraform_data.agent_image]
  }

  depends_on = [
    google_secret_manager_secret_iam_member.agent,
    google_storage_bucket_iam_member.agent,
    google_storage_bucket_iam_binding.no_viewers,
  ]
}

resource "terraform_data" "agent_image" {
  input = var.agent_image
}
