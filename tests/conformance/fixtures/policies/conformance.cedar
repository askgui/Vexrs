@id("conf.gate_paid")
@vexrs_reviewed("2026-12-09")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.EngineService/GatePaid",
  resource is Vexrs::Tenant
) when {
  resource has profile && resource.profile.plan == "paid"
};

@id("conf.eval_error")
@vexrs_reviewed("2026-12-09")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.EngineService/RuntimeEvalError",
  resource is Vexrs::Tenant
) when {
  9223372036854775807 + context.request_time > 0
};

@id("conf.forbid_permit")
@vexrs_reviewed("2026-12-09")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.EngineService/ForbidWins",
  resource
);

@id("conf.forbid_deny")
@vexrs_reviewed("2026-12-09")
forbid (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.EngineService/ForbidWins",
  resource
);

@id("conf.update_widget")
@vexrs_reviewed("2026-12-09")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.EngineService/UpdateWidget",
  resource is App::Widget
);
