//! Prueba de ida y vuelta de la fase 0, siempre con datos inventados.
//!
//! - `fase0 antiguo` y `fase0 nuevo`: crean una cuenta en el servidor local con ese cifrado.
//! - `fase0 preparar-extension` y, despues, el navegador: prueba con la extension oficial.
//! - `fase0 leer`: muestra lo que se edita en la web de bitwarden.com. No escribe nada.
//! - `fase0 leer local`: lo mismo con la cuenta inventada del servidor local.
//! - `fase0 cuenta`: usa una cuenta de prueba de bitwarden.com. Solo toca lo que crea.

mod acceso;
mod extension;
mod leer;
mod sesion;

use std::{io::Write, num::NonZeroU32};

use acceso::{ClaveApi, Codigo};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bitwarden_auth::{AuthClientExt, registration::UserMasterPasswordRegistrationRequest};
use bitwarden_core::ClientSettings;
use bitwarden_crypto::Kdf;
use bitwarden_vault::{
    CipherCreateRequest, CipherEditRequest, CipherRepromptType, CipherViewType, FieldType,
    FieldView, LoginUriView, LoginView, generate_totp,
};
use sesion::{Servidor, Sesion};

const LOCAL: &str = "http://127.0.0.1:8087";

fn aleatorio() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn ok(texto: &str) {
    println!("  bien  {texto}");
}

async fn registrar(correo: &str, clave: &str, cifrado_nuevo: bool) -> Result<()> {
    // El cliente del SDK va primero: deja preparado el TLS que usa el resto.
    let ajustes = ClientSettings {
        identity_url: format!("{LOCAL}/identity"),
        api_url: format!("{LOCAL}/api"),
        ..Default::default()
    };
    let sdk = bitwarden_core::Client::new(Some(ajustes));
    let http = reqwest::Client::new();
    let verificacion: String = http
        .post(format!("{LOCAL}/identity/accounts/register/send-verification-email"))
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&serde_json::json!({ "email": correo, "name": "Prueba", "receiveMarketingEmails": false }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if cifrado_nuevo {
        sdk.auth_new()
            .registration()
            .post_keys_for_user_password_registration(UserMasterPasswordRegistrationRequest {
                email: correo.into(),
                salt: correo.into(),
                master_password: clave.into(),
                master_password_hint: None,
                email_verification_token: Some(verificacion),
                sales_assisted_token: None,
                organization_user_id: None,
                org_invite_token: None,
                org_sponsored_free_family_plan_token: None,
                accept_emergency_access_invite_token: None,
                accept_emergency_access_id: None,
                provider_invite_token: None,
                provider_user_id: None,
                open_org_invite: None,
            })
            .await?;
        return Ok(());
    }
    let vueltas = 600_000;
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(vueltas).context("kdf")?,
    };
    let k = sdk
        .auth()
        .make_register_keys(correo.into(), clave.into(), kdf)?;
    let r = http
        .post(format!("{LOCAL}/identity/accounts/register/finish"))
        .json(&serde_json::json!({
            "email": correo, "emailVerificationToken": verificacion,
            "masterPasswordHash": k.master_password_hash.to_string(),
            "userSymmetricKey": k.encrypted_user_key.to_string(), "kdf": 0, "kdfIterations": vueltas,
            "userAsymmetricKeys": { "publicKey": k.keys.public.to_string(), "encryptedPrivateKey": k.keys.private.to_string() }
        }))
        .send()
        .await?;
    if !r.status().is_success() {
        bail!("registro rechazado: {} {}", r.status(), r.text().await?);
    }
    Ok(())
}

fn sin_codigo(c: Codigo) -> Result<String> {
    bail!("el servidor pide un codigo que no se esperaba: {c:?}")
}

fn preguntar(texto: &str) -> Result<String> {
    print!("{texto}");
    std::io::stdout().flush()?;
    let mut linea = String::new();
    let leidos = std::io::stdin().read_line(&mut linea)?;
    ensure!(leidos > 0, "se ha cerrado la entrada");
    Ok(linea.trim().to_owned())
}

/// Se pide dos veces porque no se ve: asi se descubren las erratas y los pegados que no llegan.
fn preguntar_clave() -> Result<String> {
    println!("La contrasena no se ve. Puedes teclearla o pegarla con clic derecho.");
    for _ in 0..3 {
        let una = rpassword::prompt_password("Contrasena maestra: ")?;
        if una.is_empty() {
            println!("No ha llegado nada. Si has usado Ctrl+V, prueba con clic derecho.");
            continue;
        }
        if rpassword::prompt_password("Escribela otra vez: ")? == una {
            return Ok(una);
        }
        println!("No coinciden. Vuelve a empezar.");
    }
    bail!("no se ha podido leer la contrasena; no se ha enviado nada")
}

fn preguntar_oculto(texto: &str) -> Result<String> {
    let leido = rpassword::prompt_password(texto)?;
    ensure!(
        !leido.trim().is_empty(),
        "no ha llegado nada; si has usado Ctrl+V, prueba con clic derecho"
    );
    Ok(leido)
}

/// Windows da 1 MB de pila al hilo principal y las operaciones del SDK necesitan mas.
const PILA: usize = 8 * 1024 * 1024;

fn main() -> Result<()> {
    std::thread::Builder::new()
        .stack_size(PILA)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(PILA)
                .enable_all()
                .build()?
                .block_on(elegir())
        })?
        .join()
        .map_err(|_| anyhow!("la prueba ha terminado de forma inesperada"))?
}

async fn elegir() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("antiguo") => local(false).await,
        Some("nuevo") => local(true).await,
        Some("cuenta") => cuenta().await,
        Some("leer") => leer_cambios(std::env::args().nth(2).as_deref() == Some("local")).await,
        Some("preparar-extension") => preparar_extension().await,
        // Asi arranca el navegador los programas con los que habla.
        Some(o) if o.starts_with("chrome-extension://") => {
            let cuenta = serde_json::from_slice(&std::fs::read(cuenta_extension()?)?)?;
            extension::atender(&Servidor::propio(LOCAL), &cuenta).await
        }
        _ => bail!("opciones: antiguo, nuevo, cuenta, leer, preparar-extension"),
    }
}

async fn local(cifrado_nuevo: bool) -> Result<()> {
    let servidor = Servidor::propio(LOCAL);
    let correo = format!("prueba-{}@example.test", aleatorio());
    let clave = aleatorio();
    registrar(&correo, &clave, cifrado_nuevo).await?;
    ok("cuenta de prueba creada");

    let (uno, dos) = (dispositivo(), dispositivo());
    let malo = Sesion::entrar(&servidor, &uno, &correo, "incorrecta", &mut sin_codigo).await;
    ensure!(malo.is_err());
    ok("una clave incorrecta se rechaza");

    let a = Sesion::entrar(&servidor, &uno, &correo, &clave, &mut sin_codigo).await?;
    ensure!(
        a.cifrado_nuevo == cifrado_nuevo,
        "la cuenta no usa el cifrado esperado"
    );
    a.sincronizar().await?;
    ensure!(a.pm.vault().ciphers().get_all().await?.successes.is_empty());
    ok("login y sincronizacion de una boveda vacia");
    let b = Sesion::entrar(&servidor, &dos, &correo, &clave, &mut sin_codigo).await?;
    ida_y_vuelta(&a, &b).await?;

    let api = a.clave_api(&correo, &clave).await?;
    let (tres, cuatro) = (dispositivo(), dispositivo());
    let falsa = ClaveApi {
        id: api.id.clone(),
        secreto: aleatorio(),
    };
    ensure!(
        Sesion::entrar_con_api(&servidor, &tres, &falsa, &clave)
            .await
            .is_err()
    );
    ensure!(
        Sesion::entrar_con_api(&servidor, &tres, &api, "incorrecta")
            .await
            .is_err()
    );
    ok("se rechazan una clave API falsa y una contrasena maestra incorrecta");
    let c = Sesion::entrar_con_api(&servidor, &tres, &api, &clave).await?;
    c.sincronizar().await?;
    let d = Sesion::entrar_con_api(&servidor, &cuatro, &api, &clave).await?;
    println!("  Lo mismo, entrando con la clave API:");
    ida_y_vuelta(&c, &d).await?;

    let semilla = a.activar_2fa(&correo, &clave).await?;
    let mut pedidos = Vec::new();
    // El servidor no acepta dos veces el mismo codigo: se usa el del tramo siguiente.
    let mut responder = |c: Codigo| {
        pedidos.push(c);
        let siguiente = chrono::Utc::now() + chrono::Duration::seconds(30);
        Ok(generate_totp(semilla.clone(), Some(siguiente))?.code)
    };
    Sesion::entrar(&servidor, &dispositivo(), &correo, &clave, &mut responder).await?;
    ensure!(pedidos == [Codigo::AppDosPasos]);
    ok("login con 2FA por app");
    let falso = &mut |_| Ok("000000".to_owned());
    ensure!(
        Sesion::entrar(&servidor, &dispositivo(), &correo, &clave, falso)
            .await
            .is_err()
    );
    ok("un codigo 2FA falso se rechaza");

    Ok(())
}

fn preguntar_cuenta() -> Result<(ClaveApi, String)> {
    println!("Usa solo tu cuenta de PRUEBA de bitwarden.com. Nada de lo que escribas se guarda.\n");
    println!("Hace falta la clave API, porque bitwarden.com toma por bots a los programas nuevos.");
    println!("Esta en vault.bitwarden.com > Configuracion > Seguridad > Claves > Ver clave API.\n");
    let api = ClaveApi {
        id: preguntar("client_id (empieza por user.): ")?,
        secreto: preguntar_oculto("client_secret (no se ve): ")?,
    };
    ensure!(
        api.id.starts_with("user."),
        "el client_id debe empezar por user."
    );
    Ok((api, preguntar_clave()?))
}

async fn leer_cambios(en_local: bool) -> Result<()> {
    let sesion = if en_local {
        let c: extension::Cuenta = serde_json::from_slice(&std::fs::read(cuenta_extension()?)?)?;
        let servidor = Servidor::propio(LOCAL);
        Sesion::entrar(
            &servidor,
            &dispositivo(),
            &c.correo,
            &c.clave,
            &mut sin_codigo,
        )
        .await?
    } else {
        let (api, clave) = preguntar_cuenta()?;
        Sesion::entrar_con_api(&Servidor::bitwarden_com(), &dispositivo(), &api, &clave).await?
    };
    let mut antes = leer::Foto::hacer(&sesion).await?;
    println!("\nDentro. Este modo solo lee. Entradas que veo:");
    for nombre in antes.nombres() {
        println!("  - {nombre}");
    }
    println!(
        "\nEdita algo en la web y guardalo. Los cambios se veran aqui, contrasenas incluidas."
    );
    loop {
        let orden = preguntar("\nPulsa Intro para leer los cambios, o escribe fin para salir: ")?;
        if orden.eq_ignore_ascii_case("fin") {
            return Ok(());
        }
        let ahora = leer::Foto::hacer(&sesion).await?;
        let cambios = antes.cambios(&ahora);
        if cambios.is_empty() {
            println!("No veo cambios. Comprueba que has pulsado Guardar en la web.");
        }
        for linea in cambios {
            println!("{linea}");
        }
        antes = ahora;
    }
}

async fn cuenta() -> Result<()> {
    let (api, clave) = preguntar_cuenta()?;
    let servidor = Servidor::bitwarden_com();
    let este = dispositivo();
    let a = Sesion::entrar_con_api(&servidor, &este, &api, &clave).await?;
    a.sincronizar().await?;
    ok(if a.cifrado_nuevo {
        "login (cifrado nuevo)"
    } else {
        "login (cifrado antiguo)"
    });
    let hay = a.pm.vault().ciphers().get_all().await?;
    ensure!(
        hay.successes.is_empty() && hay.failures.is_empty(),
        "la boveda no esta vacia: por seguridad no sigo"
    );
    let b = Sesion::entrar_con_api(&servidor, &este, &api, &clave).await?;
    ida_y_vuelta(&a, &b).await?;

    let muestra = nueva_entrada("Prueba fase0", "clave-inventada-ñ€🔐");
    b.pm.vault().ciphers().create(muestra).await?;
    println!("\nPrueba completa. He dejado una entrada llamada \"Prueba fase0\".");
    println!("Abrela en vault.bitwarden.com: la contrasena debe ser clave-inventada-ñ€🔐");
    Ok(())
}

fn cuenta_extension() -> Result<std::path::PathBuf> {
    let programa = std::env::current_exe()?;
    Ok(programa.with_file_name("cuenta-inventada.json"))
}

/// Crea en el servidor local la cuenta inventada que usaran la extension y este programa.
async fn preparar_extension() -> Result<()> {
    let cuenta = extension::Cuenta {
        correo: format!("extension-{}@example.test", aleatorio()),
        clave: aleatorio(),
    };
    registrar(&cuenta.correo, &cuenta.clave, true).await?;
    let servidor = Servidor::propio(LOCAL);
    let (correo, clave) = (&cuenta.correo, &cuenta.clave);
    let s = Sesion::entrar(&servidor, &dispositivo(), correo, clave, &mut sin_codigo).await?;
    let entrada = nueva_entrada("Prueba extension", "clave-inventada-ñ€🔐");
    s.pm.vault().ciphers().create(entrada).await?;
    std::fs::write(cuenta_extension()?, serde_json::to_vec(&cuenta)?)?;
    ok("cuenta inventada lista para la extension");
    Ok(())
}

fn dispositivo() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn nueva_entrada(nombre: &str, clave: &str) -> CipherCreateRequest {
    CipherCreateRequest {
        organization_id: None,
        collection_ids: vec![],
        folder_id: None,
        name: nombre.into(),
        notes: Some("línea 1\nlínea 2".into()),
        favorite: true,
        reprompt: CipherRepromptType::None,
        r#type: CipherViewType::Login(LoginView {
            username: Some("usuario.inventado".into()),
            password: Some(clave.into()),
            password_revision_date: None,
            uris: Some(vec![LoginUriView {
                uri: Some("https://example.test/entrar?a=1&b=ñ".into()),
                r#match: None,
                uri_checksum: None,
            }]),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        fields: vec![FieldView {
            name: Some("PIN del móvil".into()),
            value: Some(aleatorio()),
            r#type: FieldType::Hidden,
            linked_id: None,
        }],
        archived_date: None,
    }
}

/// Dos sesiones de la misma cuenta escriben y se leen entre si.
async fn ida_y_vuelta(a: &Sesion, b: &Sesion) -> Result<()> {
    let secreto = format!("ñ€🔐\"\\ {}", aleatorio());
    let nombre = format!("Cuenta española {}", aleatorio());
    let peticion = nueva_entrada(&nombre, &secreto);
    let campo = peticion.fields[0].clone();
    let creada = a.pm.vault().ciphers().create(peticion).await?;
    let id = creada.id.context("sin id")?;
    ok("entrada creada en el servidor");

    let bruto = a.en_bruto().await?;
    ensure!(
        bruto.contains(&id.to_string()),
        "el servidor no tiene la entrada"
    );
    let valor_campo = campo.value.clone().context("campo")?;
    for visible in [
        secreto.trim_start_matches("ñ€🔐\"\\ "),
        &nombre,
        &valor_campo,
        "usuario.inventado",
    ] {
        ensure!(
            !bruto.contains(visible),
            "hay datos sin cifrar en el servidor"
        );
    }
    ok("el servidor solo guarda datos cifrados");

    b.sincronizar().await?;
    let leida = b.pm.vault().ciphers().get(id).await?;
    let l = leida.login.clone().context("sin login")?;
    ensure!(leida.name == nombre && leida.favorite);
    ensure!(leida.notes.as_deref() == Some("línea 1\nlínea 2"));
    ensure!(l.password.as_deref() == Some(secreto.as_str()));
    ensure!(
        l.uris.as_ref().and_then(|u| u[0].uri.as_deref())
            == Some("https://example.test/entrar?a=1&b=ñ")
    );
    ensure!(leida.fields.as_ref().and_then(|f| f[0].value.clone()) == campo.value);
    ok("otro dispositivo lee exactamente lo mismo");

    let codigo = generate_totp(l.totp.clone().context("sin totp")?, None)?;
    ensure!(codigo.code.len() == 6);
    ok("genera el codigo 2FA");

    // B cambia la clave; A sigue con la copia antigua.
    let antigua = a.pm.vault().ciphers().get(id).await?;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let nueva = aleatorio();
    let mut cambio = leida.clone();
    cambio.login.as_mut().context("login")?.password = Some(nueva.clone());
    b.pm.vault()
        .ciphers()
        .edit(CipherEditRequest::try_from(cambio)?)
        .await?;
    a.sincronizar().await?;
    let vista = a.pm.vault().ciphers().get(id).await?;
    ensure!(vista.login.as_ref().and_then(|l| l.password.as_deref()) == Some(nueva.as_str()));
    ensure!(
        vista
            .password_history
            .as_ref()
            .is_some_and(|h| h.iter().any(|p| p.password == secreto))
    );
    ensure!(vista.fields.as_ref().and_then(|f| f[0].value.clone()) == campo.value);
    ok("editar conserva el resto y guarda la clave anterior en el historial");

    let mut viejo = antigua;
    viejo.name = "NO DEBE GUARDARSE".into();
    let conflicto =
        a.pm.vault()
            .ciphers()
            .edit(CipherEditRequest::try_from(viejo)?)
            .await;
    b.sincronizar().await?;
    let tras = b.pm.vault().ciphers().get(id).await?;
    match conflicto {
        Err(e) if tras.name == nombre => ok(&format!("un cambio antiguo se rechaza ({e})")),
        _ => println!(
            "  OJO   un cambio antiguo ha sobrescrito al nuevo: hay que protegerlo nosotros"
        ),
    }

    let c = b.pm.vault().ciphers();
    c.soft_delete(id).await?;
    a.sincronizar().await?;
    ensure!(a.pm.vault().ciphers().get(id).await?.deleted_date.is_some());
    c.restore(id).await?;
    a.sincronizar().await?;
    ensure!(a.pm.vault().ciphers().get(id).await?.deleted_date.is_none());
    c.delete(id).await?;
    a.sincronizar().await?;
    ensure!(a.pm.vault().ciphers().get_all().await?.successes.is_empty());
    ok("papelera, restaurar y borrar");

    Ok(())
}
