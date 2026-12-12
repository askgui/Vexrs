//! Gera um `loadtest.toml` inicial a partir da política do projeto.

use vexrs_policy::{
    effective_scope, MethodInfo, MinRole, PolicyModel, Scope, ServiceInfo, Surface,
};

use crate::Result;

struct Cand<'a> {
    svc: &'a ServiceInfo,
    method: &'a MethodInfo,
}

impl Cand<'_> {
    fn full(&self) -> String {
        self.svc.method_full_name(self.method)
    }

    fn min_role(&self) -> MinRole {
        self.method
            .policy
            .as_ref()
            .map(|p| p.min_role)
            .unwrap_or(MinRole::Unspecified)
    }

    fn read_only(&self) -> bool {
        self.method.policy.as_ref().is_some_and(|p| p.read_only)
    }

    fn idempotent(&self) -> bool {
        self.method.policy.as_ref().is_some_and(|p| p.idempotent)
    }

    fn fields(&self) -> String {
        if self.method.request_fields.is_empty() {
            "sem campos".to_string()
        } else {
            self.method
                .request_fields
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

fn member_level(c: &Cand<'_>) -> bool {
    matches!(c.min_role(), MinRole::Member | MinRole::Unspecified)
}

fn step_block(c: &Cand<'_>) -> String {
    let mut s = format!(
        "# campos da requisição: {}\n[[journey.step]]\nmethod = \"{}\"\nbody = {{}}\n",
        c.fields(),
        c.full()
    );
    if c.idempotent() {
        s.push_str("idempotency = \"unique\"\n");
    }
    s
}

fn comment_out(block: &str) -> String {
    block
        .lines()
        .map(|l| {
            if l.is_empty() {
                "#".to_string()
            } else {
                format!("# {l}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

pub fn generate(model: &PolicyModel, proto_dirs: &[String]) -> Result<String> {
    let mut cands = Vec::new();
    for svc in &model.services {
        let surface = svc
            .policy
            .as_ref()
            .map(|p| p.surface)
            .unwrap_or(Surface::Unspecified);
        if surface == Surface::Internal || surface == Surface::Unspecified {
            continue;
        }
        for m in &svc.methods {
            if m.client_streaming || m.server_streaming {
                continue;
            }
            if m.policy.is_none() {
                continue;
            }
            cands.push(Cand { svc, method: m });
        }
    }
    if cands.is_empty() {
        return Err(
            "nenhum método elegível (unário, com política, fora da superfície INTERNAL)".into(),
        );
    }

    let reads: Vec<&Cand<'_>> = cands
        .iter()
        .filter(|c| c.read_only() && member_level(c))
        .collect();
    let writes: Vec<&Cand<'_>> = cands
        .iter()
        .filter(|c| !c.read_only() && member_level(c))
        .collect();
    let admins: Vec<&Cand<'_>> = cands
        .iter()
        .filter(|c| c.min_role() == MinRole::AdminRole)
        .collect();
    let platform_admins: Vec<&Cand<'_>> = cands
        .iter()
        .filter(|c| c.min_role() == MinRole::PlatformAdmin)
        .collect();
    let resource_read = cands.iter().find(|c| {
        c.read_only()
            && c.method
                .policy
                .as_ref()
                .is_some_and(|p| effective_scope(p, c.svc.policy.as_ref()) == Scope::Resource)
    });

    let mut out = String::new();
    out.push_str(
        "# Teste de carga do Vexrs — gerado por `vexrs loadtest init`.\n\
         # Revise os TODO, defina as variáveis de ambiente e valide com `vexrs loadtest plan`.\n\
         # Segredos nunca ficam neste arquivo: use `token_env`/`secret_env`.\n\n",
    );
    out.push_str("[target]\n# TODO: endereço do servidor sob teste (somente http://, sem TLS nesta versão).\n");
    out.push_str("url = \"http://127.0.0.1:50051\"\ntransport = \"grpc\"   # grpc | grpc-web\nenvironment = \"local\" # local | staging | production\n\n");
    out.push_str("[safety]\n# Métodos que não são read_only só rodam com allow_writes = true.\nallow_writes = false\nmax_users = 2000\nmax_duration_secs = 3600\n\n");
    out.push_str("[proto]\n");
    if proto_dirs.is_empty() {
        out.push_str("dirs = [\"proto\"]\n\n");
    } else {
        let list = proto_dirs
            .iter()
            .map(|d| format!("\"{}\"", d.replace('\\', "/")))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("dirs = [{list}]\n\n"));
    }
    out.push_str("[criteria]\np95_ms = 500\np99_ms = 1500\nmax_error_rate = 0.01\nmax_client_lag_ms = 100\n# Violações de segurança sob carga têm tolerância zero (não configurável).\n\n");
    out.push_str("[load]\n# smoke: 3 usuários para validar as jornadas · hold: N usuários · staircase: degraus.\nmode = \"staircase\"\nsteps = [10, 25, 50, 100]\nstep_duration_secs = 60\nramp_secs = 10\n\n");

    let admin_reads: Vec<&Cand<'_>> = admins.iter().copied().filter(|c| c.read_only()).collect();
    let admin_writes: Vec<&Cand<'_>> = admins.iter().copied().filter(|c| !c.read_only()).collect();
    let plat_reads: Vec<&Cand<'_>> = platform_admins
        .iter()
        .copied()
        .filter(|c| c.read_only())
        .collect();
    let plat_writes: Vec<&Cand<'_>> = platform_admins
        .iter()
        .copied()
        .filter(|c| !c.read_only())
        .collect();

    let member_persona = "[[persona]]\nname = \"membro\"\nkind = \"bearer\"\ntoken_env = \"VEXRS_LT_MEMBRO_TOKEN\"\n# TODO: contexto desta persona (<org>/<tenant>).\ncontext = \"minha-org/meu-tenant\"\nrole = \"MEMBER\"\nweight = 8\n";
    if reads.is_empty() {
        out.push_str("# AVISO: não há métodos de leitura ao alcance de MEMBER. Habilite `allow_writes`,\n# descomente a persona e as jornadas abaixo e ajuste os corpos antes de rodar.\n");
        out.push_str(&comment_out(member_persona));
    } else {
        out.push_str(member_persona);
    }
    out.push('\n');
    if !admins.is_empty() {
        let admin_persona = "[[persona]]\nname = \"admin\"\nkind = \"bearer\"\ntoken_env = \"VEXRS_LT_ADMIN_TOKEN\"\ncontext = \"minha-org/meu-tenant\"\nrole = \"ADMIN_ROLE\"\nweight = 2\n";
        if admin_reads.is_empty() {
            out.push_str(&comment_out(admin_persona));
        } else {
            out.push_str(admin_persona);
        }
        out.push('\n');
    }
    if !platform_admins.is_empty() {
        let plat_persona = "[[persona]]\nname = \"platform_admin\"\nkind = \"bearer\"\ntoken_env = \"VEXRS_LT_PLATFORM_ADMIN_TOKEN\"\ncontext = \"minha-org/meu-tenant\"\nrole = \"PLATFORM_ADMIN\"\nweight = 1\n";
        if plat_reads.is_empty() {
            out.push_str(&comment_out(plat_persona));
        } else {
            out.push_str(plat_persona);
        }
        out.push('\n');
    }

    if !reads.is_empty() {
        out.push_str("[[journey]]\nname = \"leitura\"\nweight = 70\nthink_ms = [500, 2000]\npersona = \"membro\"\n");
        for c in &reads {
            out.push_str(&step_block(c));
        }
        out.push('\n');
    }
    if !writes.is_empty() {
        let mut block = String::from("[[journey]]\nname = \"escrita\"\nweight = 30\nthink_ms = [1000, 3000]\npersona = \"membro\"\n");
        for c in &writes {
            block.push_str(&step_block(c));
        }
        out.push_str(
            "# Jornada de escrita: habilite `[safety] allow_writes = true` e descomente.\n",
        );
        out.push_str(&comment_out(&block));
        out.push('\n');
    }
    if !admin_reads.is_empty() {
        let mut block = String::from("[[journey]]\nname = \"administracao\"\nweight = 10\nthink_ms = [1000, 4000]\npersona = \"admin\"\n");
        for c in &admin_reads {
            block.push_str(&step_block(c));
        }
        out.push_str(&block);
        out.push('\n');
    }
    if !admin_writes.is_empty() {
        let mut block = String::from("[[journey]]\nname = \"administracao-escrita\"\nweight = 5\nthink_ms = [1000, 4000]\npersona = \"admin\"\n");
        for c in &admin_writes {
            block.push_str(&step_block(c));
        }
        out.push_str(
            "# Jornada administrativa de escrita: habilite `allow_writes` e descomente.\n",
        );
        out.push_str(&comment_out(&block));
        out.push('\n');
    }
    if !plat_reads.is_empty() {
        let mut block = String::from("[[journey]]\nname = \"plataforma\"\nweight = 5\nthink_ms = [1000, 4000]\npersona = \"platform_admin\"\n");
        for c in &plat_reads {
            block.push_str(&step_block(c));
        }
        out.push_str(&block);
        out.push('\n');
    }
    if !plat_writes.is_empty() {
        let mut block = String::from("[[journey]]\nname = \"plataforma-escrita\"\nweight = 5\nthink_ms = [1000, 4000]\npersona = \"platform_admin\"\n");
        for c in &plat_writes {
            block.push_str(&step_block(c));
        }
        out.push_str("# Jornada de plataforma (escrita): habilite `allow_writes` e descomente.\n");
        out.push_str(&comment_out(&block));
        out.push('\n');
    }

    // Sonda de isolamento entre tenants (a invariante central do framework).
    let probe_method = resource_read
        .map(|c| c.full())
        .or_else(|| reads.first().map(|c| c.full()))
        .unwrap_or_else(|| "pacote.Servico/Metodo".to_string());
    let probe = format!(
        "[[journey]]\nname = \"sonda-isolamento\"\nweight = 5\nthink_ms = [1000, 3000]\npersona = \"membro\"\n[[journey.step]]\nmethod = \"{probe_method}\"\n# TODO: id de um recurso que pertence a OUTRO tenant (exportado em VEXRS_LT_ID_OUTRO_TENANT).\nbody = {{ id = \"${{env:VEXRS_LT_ID_OUTRO_TENANT}}\" }}\n# Acesso entre tenants deve ser NotFound; qualquer outra resposta sob carga é violação.\nexpect = \"NotFound\"\n"
    );
    out.push_str("# Sonda de isolamento: descomente após definir o id de outro tenant e ajuste o campo do corpo.\n");
    out.push_str(&comment_out(&probe));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use vexrs_policy::{ApiKeyAccess, Auth, MethodPolicy, ServicePolicy};

    fn method(name: &str, role: MinRole, read_only: bool, idempotent: bool) -> MethodInfo {
        MethodInfo {
            name: name.into(),
            policy: Some(MethodPolicy {
                auth: Auth::Required,
                scope: Scope::Tenant,
                min_role: role,
                api_key: ApiKeyAccess::Allowed,
                idempotent,
                rate: None,
                read_only,
                engine: None,
            }),
            ..Default::default()
        }
    }

    fn model() -> PolicyModel {
        PolicyModel {
            schema_version: PolicyModel::default().schema_version,
            services: vec![
                ServiceInfo {
                    package: "app.api.v1".into(),
                    name: "Notes".into(),
                    policy: Some(ServicePolicy {
                        surface: Surface::Api,
                        default_scope: Scope::Tenant,
                        ..Default::default()
                    }),
                    methods: vec![
                        method("GetNote", MinRole::Member, true, false),
                        method("CreateNote", MinRole::Member, false, true),
                        method("PurgeNotes", MinRole::AdminRole, false, false),
                    ],
                },
                ServiceInfo {
                    package: "app.internal.v1".into(),
                    name: "Sync".into(),
                    policy: Some(ServicePolicy {
                        surface: Surface::Internal,
                        ..Default::default()
                    }),
                    methods: vec![method("Sync", MinRole::Member, true, false)],
                },
            ],
        }
    }

    #[test]
    fn generated_config_parses_and_skips_internal_surface() {
        let text = generate(&model(), &["proto".into()]).expect("generate");
        let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e}\n---\n{text}"));
        assert!(
            !text.contains("Sync"),
            "superfície INTERNAL não deve aparecer"
        );
        // `PurgeNotes` exige ADMIN_ROLE e escreve: persona e jornada admin ficam comentadas.
        assert_eq!(cfg.personas.len(), 1);
        assert!(text.contains("# name = \"admin\""));
        assert_eq!(cfg.journeys[0].name, "leitura");
        assert!(!cfg.safety.allow_writes);
    }

    #[test]
    fn writes_are_commented_out_by_default() {
        let text = generate(&model(), &[]).expect("generate");
        assert!(text.contains("# method = \"app.api.v1.Notes/CreateNote\""));
        assert!(text.contains("# idempotency = \"unique\""));
        let cfg = Config::parse(&text).expect("parse");
        assert!(cfg
            .journeys
            .iter()
            .all(|j| j.steps.iter().all(|s| !s.method.ends_with("CreateNote"))));
    }

    #[test]
    fn isolation_probe_template_is_present_but_inactive() {
        let text = generate(&model(), &[]).expect("generate");
        assert!(text.contains("# expect = \"NotFound\""));
        let cfg = Config::parse(&text).expect("parse");
        assert!(cfg.journeys.iter().all(|j| j.name != "sonda-isolamento"));
    }

    #[test]
    fn no_eligible_methods_is_an_error() {
        let mut m = model();
        m.services.clear();
        assert!(generate(&m, &[]).is_err());
    }

    #[test]
    fn platform_admin_methods_get_platform_admin_persona() {
        let mut m = model();
        m.services[0]
            .methods
            .push(method("ListTenants", MinRole::PlatformAdmin, true, false));
        let text = generate(&m, &[]).expect("generate");
        let cfg = Config::parse(&text).expect("parse");
        let report = crate::plan::analyze(&cfg, &m, 10);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
}
