# List of metrics reported cluster wide

Each metric includes a label for the server that calculated the metric.
Each metric has a label for the server that generated the metric.

These metrics can be from any OpenStor server once per collection.

| Name                                         | Description                                                                                                         |
|:---------------------------------------------|:--------------------------------------------------------------------------------------------------------------------|
| `openstor_bucket_objects_size_distribution`     | Distribution of object sizes in the bucket, includes label for the bucket name.                                     |
| `openstor_bucket_replication_failed_bytes`      | Total number of bytes failed at least once to replicate.                                                            |
| `openstor_bucket_replication_pending_bytes`     | Total bytes pending to replicate.                                                                                   |
| `openstor_bucket_replication_received_bytes`    | Total number of bytes replicated to this bucket from another source bucket.                                         |
| `openstor_bucket_replication_sent_bytes`        | Total number of bytes replicated to the target bucket.                                                              |
| `openstor_bucket_replication_pending_count`     | Total number of replication operations pending for this bucket.                                                     |
| `openstor_bucket_replication_failed_count`      | Total number of replication foperations failed for this bucket.                                                     |
| `openstor_bucket_usage_object_total`            | Total number of objects                                                                                             |
| `openstor_bucket_usage_total_bytes`             | Total bucket size in bytes                                                                                          |
| `openstor_cache_hits_total`                     | Total number of disk cache hits                                                                                     |
| `openstor_cache_missed_total`                   | Total number of disk cache misses                                                                                   |
| `openstor_cache_sent_bytes`                     | Total number of bytes served from cache                                                                             |
| `openstor_cache_total_bytes`                    | Total size of cache disk in bytes                                                                                   |
| `openstor_cache_usage_info`                     | Total percentage cache usage, value of 1 indicates high and 0 low, label level is set as well                       |
| `openstor_cache_used_bytes`                     | Current cache usage in bytes                                                                                        |
| `openstor_cluster_capacity_raw_free_bytes`      | Total free capacity online in the cluster.                                                                          |
| `openstor_cluster_capacity_raw_total_bytes`     | Total capacity online in the cluster.                                                                               |
| `openstor_cluster_capacity_usable_free_bytes`   | Total free usable capacity online in the cluster.                                                                   |
| `openstor_cluster_capacity_usable_total_bytes`  | Total usable capacity online in the cluster.                                                                        |
| `openstor_cluster_nodes_offline_total`          | Total number of OpenStor nodes offline.                                                                                |
| `openstor_cluster_nodes_online_total`           | Total number of OpenStor nodes online.                                                                                 |
| `openstor_heal_objects_error_total`             | Objects for which healing failed in current self healing run                                                        |
| `openstor_heal_objects_heal_total`              | Objects healed in current self healing run                                                                          |
| `openstor_heal_objects_total`                   | Objects scanned in current self healing run                                                                         |
| `openstor_heal_time_last_activity_nano_seconds` | Time elapsed (in nano seconds) since last self healing activity. This is set to -1 until initial self heal activity |
| `openstor_inter_node_traffic_received_bytes`    | Total number of bytes received from other peer nodes.                                                               |
| `openstor_inter_node_traffic_sent_bytes`        | Total number of bytes sent to the other peer nodes.                                                                 |
| `openstor_node_disk_free_bytes`                 | Total storage available on a disk.                                                                                  |
| `openstor_node_disk_total_bytes`                | Total storage on a disk.                                                                                            |
| `openstor_node_disk_used_bytes`                 | Total storage used on a disk.                                                                                       |
| `openstor_node_file_descriptor_limit_total`     | Limit on total number of open file descriptors for the OpenStor Server process.                                        |
| `openstor_node_file_descriptor_open_total`      | Total number of open file descriptors by the OpenStor Server process.                                                  |
| `openstor_node_io_rchar_bytes`                  | Total bytes read by the process from the underlying storage system including cache, /proc/[pid]/io rchar            |
| `openstor_node_io_read_bytes`                   | Total bytes read by the process from the underlying storage system, /proc/[pid]/io read_bytes                       |
| `openstor_node_io_wchar_bytes`                  | Total bytes written by the process to the underlying storage system including page cache, /proc/[pid]/io wchar      |
| `openstor_node_io_write_bytes`                  | Total bytes written by the process to the underlying storage system, /proc/[pid]/io write_bytes                     |
| `openstor_node_process_starttime_seconds`       | Start time for OpenStor process per node, time in seconds since Unix epoc.                                             |
| `openstor_node_process_uptime_seconds`          | Uptime for OpenStor process per node in seconds.                                                                       |
| `openstor_node_syscall_read_total`              | Total read SysCalls to the kernel. /proc/[pid]/io syscr                                                             |
| `openstor_node_syscall_write_total`             | Total write SysCalls to the kernel. /proc/[pid]/io syscw                                                            |
| `openstor_s3_requests_error_total`              | Total number S3 requests with errors                                                                                |
| `openstor_s3_requests_inflight_total`           | Total number of S3 requests currently in flight                                                                     |
| `openstor_s3_requests_total`                    | Total number S3 requests                                                                                            |
| `openstor_s3_time_ttbf_seconds_distribution`    | Distribution of the time to first byte across API calls.                                                            |
| `openstor_s3_traffic_received_bytes`            | Total number of s3 bytes received.                                                                                  |
| `openstor_s3_traffic_sent_bytes`                | Total number of s3 bytes sent                                                                                       |
| `openstor_software_commit_info`                 | Git commit hash for the OpenStor release.                                                                              |
| `openstor_software_version_info`                | OpenStor Release tag for the server                                                                                    |
