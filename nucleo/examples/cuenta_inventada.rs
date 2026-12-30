//! Crea una cuenta inventada, con algo dentro, en el servidor de pruebas de este equipo, y guarda
//! sus datos en el archivo que se le diga:
//! `cargo run --features pruebas --example cuenta_inventada -- cuenta.json`

use nucleo::{Nucleo, Paso, Servidor, alta};

const LOCAL: &str = "http://127.0.0.1:8087";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let archivo = std::env::args().nth(1).ok_or("falta el archivo")?;
    let datos = std::env::temp_dir().join(format!("cuenta-{}", uuid::Uuid::new_v4()));
    let carpeta = datos.clone();
    let motor = nucleo::motor()?;
    let tarea = motor.spawn(async move {
        let (correo, clave) = alta::cuenta_inventada(LOCAL).await;
        let n = Nucleo::abrir(&carpeta).unwrap();
        let servidor = Servidor::propio(LOCAL).unwrap();
        let Paso::Dentro(s) = n.entrar(&servidor, &correo, &clave).await.unwrap() else {
            panic!("una cuenta nueva no pide codigo")
        };
        for i in 0..40 {
            let peticion = serde_json::from_value(serde_json::json!({
                "organizationId": null, "collectionIds": [], "folderId": null, "fields": [],
                "name": format!("Sitio inventado {i:02}"), "notes": null, "favorite": i % 9 == 0,
                "reprompt": 0,
                "type": { "login": {
                    "username": format!("usuario{i}@example.test"), "password": format!("clave-{i}"),
                    "uris": [{ "uri": "https://example.test", "match": null, "uriChecksum": null }],
                    "totp": "JBSWY3DPEHPK3PXP"
                } }
            }));
            s.crear(peticion.unwrap()).await.unwrap();
        }
        s.cerrar_sesion().await.unwrap();
        serde_json::json!({ "correo": correo, "clave": clave, "servidor": LOCAL })
    });
    let cuenta = motor.block_on(tarea)?;
    std::fs::write(archivo, cuenta.to_string())?;
    // La carpeta temporal es de este mismo programa.
    let _ = std::fs::remove_dir_all(datos);
    Ok(())
}
