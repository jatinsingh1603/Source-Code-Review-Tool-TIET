A directory that already holds other files is refused as `project.state_dir` (CK-CFG-070). The state directory is left out of a scan, so a setting such as `state_dir = "src"` hid the source code.
