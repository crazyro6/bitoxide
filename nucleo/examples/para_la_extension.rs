//! Hace de programa abierto para probar la extension oficial de verdad: crea una cuenta inventada,
//! le pone un Windows Hello de mentira y espera al navegador. Dice que si salvo que este el archivo
//! `di-que-no` en la carpeta:
//! `cargo run --features pruebas --example para_la_extension -- carpeta`

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{path::PathBuf, sync::Arc};

    use nucleo::{Escritorio, Hello, Nucleo, Paso, Servidor, Sesion, UserId, alta};

    const LOCAL: &str = "http://127.0.0.1:8087";

    struct Mentira(PathBuf);
    impl Hello for Mentira {
        fn disponible(&self) -> bool {
            true
        }
        fn confirmar(&self, texto: &str) -> bool {
            let si = !self.0.join("di-que-no").exists();
            println!("pregunta: {texto}; respuesta: {si}");
            si
        }
        fn firmar(&self, _: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
            None
        }
    }

    struct Mesa(Arc<Sesion>, Arc<Mentira>);
    #[async_trait::async_trait]
    impl Escritorio for Mesa {
        async fn cuenta(&self, u: UserId) -> Option<(Arc<Sesion>, String)> {
            (self.0.usuario() == u).then(|| (self.0.clone(), "abrir la cuenta".into()))
        }
        fn hello(&self) -> Arc<dyn Hello> {
            self.1.clone()
        }
        fn texto(&self) -> String {
            "confirmar".into()
        }
        fn enlace(&self, enlace: String) {
            println!("enlace: {enlace}");
        }
    }

    let carpeta: PathBuf = std::env::args().nth(1).ok_or("falta la carpeta")?.into();
    std::fs::create_dir_all(&carpeta)?;
    let motor = nucleo::motor()?;
    let tarea = motor.spawn(async move {
        let (correo, clave) = alta::cuenta_inventada(LOCAL).await;
        let n = Nucleo::abrir(&carpeta).unwrap();
        let servidor = Servidor::propio(LOCAL).unwrap();
        let Paso::Dentro(s) = n.entrar(&servidor, &correo, &clave).await.unwrap() else {
            panic!("una cuenta nueva no pide codigo")
        };
        let hello = Arc::new(Mentira(carpeta.clone()));
        s.poner_hello(hello.clone(), "ponerlo".into(), false)
            .await
            .unwrap();
        // Con la cuenta bloqueada aqui, como estara casi siempre.
        s.bloquear().await;
        let cuenta = serde_json::json!({ "correo": correo, "clave": clave });
        std::fs::write(carpeta.join("cuenta.json"), cuenta.to_string()).unwrap();
        let canal = nucleo::nombre_de_canal(&carpeta);
        nucleo::atender_navegadores(&canal, Arc::new(Mesa(Arc::new(*s), hello))).await
    });
    Ok(motor.block_on(tarea)??)
}
