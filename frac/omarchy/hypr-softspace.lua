-- Hyprland Softspace Framebuffer, Compositor & Video Window Bridge for Omarchy (`frac` v2.0)
-- Loaded optionally from `~/.config/hypr/hyprland.lua` via `dofile(os.getenv("OMARCHY_PATH") .. "/frac/omarchy/hypr-softspace.lua")`

if o and o.window then
  o.window("frac-softspace-fb", {
    float = true,
    pin = false,
    size = "640 400",
    center = true
  })

  o.window("frac-compositor", {
    float = true,
    pin = false,
    size = "1280 720",
    center = true
  })

  o.window("frac-video", {
    float = true,
    pin = false,
    size = "1280 720",
    center = true
  })

  o.window("frac-demo", {
    float = false,
    pin = false,
    size = "1600 960",
    center = true
  })
end

if hl and hl.env then
  hl.env("OMARCHY_SOFTSPACE", "1")
  hl.env("FRAC_BOUNDARY_PROTOCOL", "HTTPC02")
  hl.env("FRAC_SOFTSPACE2", "1")
  hl.env("FRAC_ZERO_DISK_TMPFS", "/run/frac")
end
