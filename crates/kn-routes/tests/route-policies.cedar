// The platform route policies (spec p1/10 → Route check). kn migrate stores this set in core's
// edge_route_policy table and emits kn.config.edge-route-policies.changed; the edge loads it from
// GET /internal/edge-route-policies. Cedar denies by default.

// A route that names a permission needs it.
@id("route-permission")
permit (principal, action == Action::"route", resource)
when { if resource has permission then principal.permissions.contains(resource.permission) else true };

// Portal users never reach admin routes.
@id("portal-not-admin")
forbid (principal, action == Action::"route", resource)
when { resource.tags.contains("admin") && principal.userType == "PORTAL" };
