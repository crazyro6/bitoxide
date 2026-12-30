//! Comprueba el nucleo con una cuenta de PRUEBA de bitwarden.com. Solo toca lo que crea, y al
//! terminar lo borra. La clave API y la contrasena se escriben aqui y no se muestran ni se guardan.
//!
//! `comprobar_cuenta <servidor local> <archivo>` hace lo mismo con una cuenta inventada.

use std::{io::Write, time::Duration};

use nucleo::{Aviso, Fallo, Nucleo, Paso, Servidor, Sesion, boveda::*};

type Resultado<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Resultado<()> {
    let motor = nucleo::motor()?;
    let r = motor.block_on(motor.spawn(async {
        let carpeta = std::env::temp_dir().join(format!("comprobar-{}", std::process::id()));
        let r = comprobar(&Nucleo::abrir(&carpeta)?).await;
        let _ = std::fs::remove_dir_all(carpeta);
        r
    }))?;
    match &r {
        Ok(()) => println!("\nTODO BIEN. Puedes cerrar esta ventana."),
        Err(e) => println!("\nHA FALLADO: {e}\nCopia este mensaje: no lleva ningun secreto."),
    }
    r
}

fn bien(texto: &str) {
    println!("  bien  {texto}");
}

fn exigir(cierto: bool, texto: &str) -> Resultado<()> {
    if cierto { Ok(()) } else { Err(texto.into()) }
}

fn oculto(texto: &str) -> Resultado<String> {
    let t = rpassword::prompt_password(texto)?;
    exigir(
        !t.trim().is_empty(),
        "no ha llegado nada; para pegar, usa clic derecho",
    )?;
    Ok(t)
}

async fn entrar(n: &Nucleo) -> Resultado<Sesion> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [servidor, archivo] = args.as_slice() {
        let c = std::fs::read_to_string(archivo)?;
        let campo = |nombre: &str| {
            let r = c
                .split(&format!("\"{nombre}\": \""))
                .nth(1)
                .and_then(|r| r.split('"').next());
            r.unwrap_or_default().to_owned()
        };
        let s = Servidor::propio(servidor)?;
        return match n.entrar(&s, &campo("correo"), &campo("clave")).await? {
            Paso::Dentro(s) => Ok(*s),
            Paso::FaltaCodigo(_) | Paso::FaltaClave(_) => Err("pide algo mas".into()),
        };
    }
    println!("Usa solo tu cuenta de PRUEBA de bitwarden.com, nunca la de verdad.");
    println!("La clave API esta en vault.bitwarden.com > Configuracion > Seguridad > Claves.\n");
    print!("client_id (empieza por user.): ");
    std::io::stdout().flush()?;
    let mut id = String::new();
    std::io::stdin().read_line(&mut id)?;
    exigir(
        id.trim().starts_with("user."),
        "el client_id debe empezar por user.",
    )?;
    let secreto = oculto("client_secret (no se ve): ")?;
    let clave = oculto("Contrasena maestra (no se ve): ")?;
    println!();
    Ok(
        n.entrar_con_clave_api(&Servidor::bitwarden_com(), &id, &secreto, &clave)
            .await?,
    )
}

async fn comprobar(n: &Nucleo) -> Resultado<()> {
    let s = entrar(n).await?;
    s.sincronizar(true).await?;
    let antes = s.entradas().await?;
    bien(&format!(
        "entrar y sincronizar ({} entradas)",
        antes.entradas.len()
    ));
    exigir(antes.no_entendidas == 0, "hay entradas que no entendemos")?;

    let mut escucha = s.escuchar().await;
    let a = tokio::time::timeout(Duration::from_secs(20), escucha.siguiente()).await;
    match a {
        Ok(Some(Aviso::Conectado)) => bien("avisos en tiempo real conectados"),
        _ => println!("  FALTA los avisos en tiempo real no conectan; sigo con lo demas"),
    }

    let mut creadas = Vec::new();
    let r = operaciones(&s, &mut creadas).await;
    // Pase lo que pase, se borra lo creado.
    let ids: Vec<_> = creadas.iter().filter_map(|v: &CipherView| v.id).collect();
    if !ids.is_empty() {
        s.a_la_papelera(ids.clone()).await?;
        s.borrar_para_siempre(ids).await?;
        bien("papelera y borrado de lo que he creado");
    }
    r?;
    s.sincronizar(true).await?;
    let quedan = s.entradas().await?.entradas.len();
    exigir(quedan == antes.entradas.len(), "no ha quedado como estaba")?;
    s.cerrar_sesion().await?;
    bien("la cuenta queda como estaba");
    Ok(())
}

async fn operaciones(s: &Sesion, creadas: &mut Vec<CipherView>) -> Resultado<()> {
    let tipos = [
        CipherViewType::Login(LoginView {
            username: Some("usuario.inventado".into()),
            password: Some("inventada-ñ€🔐".into()),
            password_revision_date: None,
            uris: None,
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        CipherViewType::SecureNote(SecureNoteView {
            r#type: SecureNoteType::Generic,
        }),
        CipherViewType::Card(CardView {
            cardholder_name: Some("Titular".into()),
            exp_month: Some("9".into()),
            exp_year: Some("2031".into()),
            code: Some("000".into()),
            brand: None,
            number: Some("4000000000000000".into()),
        }),
    ];
    for tipo in tipos {
        let v = s
            .crear(CipherCreateRequest {
                organization_id: None,
                collection_ids: vec![],
                folder_id: None,
                name: "Comprobacion".into(),
                notes: Some("se borra sola".into()),
                favorite: false,
                reprompt: CipherRepromptType::None,
                r#type: tipo,
                fields: vec![],
                archived_date: None,
            })
            .await?;
        creadas.push(v.clone());
        s.sincronizar(true).await?;
        let guardada = s.entrada(v.id.ok_or("sin id")?).await?.vista;
        let diferencia = guardada.revision_date - v.revision_date;
        println!(
            "  dato  la fecha guardada difiere en {} microsegundos",
            diferencia.num_microseconds().unwrap_or(i64::MAX)
        );
        let mut cambio = v.clone();
        cambio.name = "Comprobacion editada".into();
        s.editar(&v, cambio.clone()).await?;
        s.sincronizar(true).await?;
        let leida = s.entrada(v.id.ok_or("sin id")?).await?;
        exigir(leida.vista.name == cambio.name, "la edicion no ha llegado")?;
        exigir(leida.solo_lectura.is_none(), "ha quedado como solo lectura")?;
        // La version de antes ya no se puede guardar.
        match s.editar(&v, v.clone()).await {
            Err(Fallo::Conflicto) => {}
            _ => return Err("se ha podido pisar un cambio mas nuevo".into()),
        }
    }
    bien("crear, editar y proteger cambios mas nuevos (3 tipos)");
    let carpeta = s.crear_carpeta("Comprobacion").await?;
    let r = s.renombrar_carpeta(&carpeta, "Comprobacion 2").await;
    s.borrar_carpeta(carpeta.id.ok_or("sin id")?).await?;
    r?;
    bien("carpetas");
    Ok(())
}
