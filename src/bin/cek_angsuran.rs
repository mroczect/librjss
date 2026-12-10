use librjss::{ClientConfig, RjssClient};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ==== SESUAIKAN INI ====
const METHOD: &str =
    "juragan.ops.doctype.master_data_nasabah.master_data_nasabah.cek_rincian_hutang_nasabah";
const ARG_KEY: &str = "nasabah"; // cek source jsscli: bisa "name" / "no_rekening"
// =======================

/// Parser angka tahan banting: terima "1,442,000.00" (string) maupun 1442000.0 (number)
mod flex {
    use serde::{Deserialize, Deserializer};
    pub fn f64<'de, D>(d: D) -> Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(d)?;
        Ok(match v {
            serde_json::Value::Number(n) => n.as_f64().unwrap_or(0.0),
            serde_json::Value::String(s) => s.replace(',', "").trim().parse::<f64>().unwrap_or(0.0),
            _ => 0.0,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Angsuran {
    #[serde(rename = "No", default)]
    no: i32,
    #[serde(rename = "Tgl_Jatuh_Tempo", default)]
    tgl_jatuh_tempo: String,
    #[serde(rename = "Tgl_Lunas_Full", default)]
    tgl_bayar: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "J_Total", default, deserialize_with = "flex::f64")]
    nominal: f64,
    #[serde(rename = "Hari_Telat", default)]
    hari_telat: i64,
}

#[derive(Debug, Deserialize)]
struct Tunggakan {
    #[serde(default)]
    tabel_angsuran: Vec<Angsuran>,
}

#[derive(Deserialize)]
struct Envelope {
    message: Tunggakan,
}

#[derive(Debug, Serialize)]
struct Hasil {
    no_rek: String,
    nama: String,
    angsuran_ke: i32,
    status_akhir: String,
    tgl_jatuh_tempo: String,
    tgl_bayar: String,
    hari_telat: i64,
    nominal: f64,
    catatan: String,
}

fn klasifikasi(
    angsuran_ke: i32,
    tunggakan: &Tunggakan,
) -> (String, String, String, i64, f64, String) {
    // Cari baris yang No == angsuran_ke
    let baris = tunggakan
        .tabel_angsuran
        .iter()
        .find(|a| a.no == angsuran_ke);

    match baris {
        None => (
            "ERROR".to_string(),
            "-".to_string(),
            "-".to_string(),
            0,
            0.0,
            format!("Angsuran ke-{} tidak ditemukan di tabel", angsuran_ke),
        ),
        Some(a) => {
            let status_akhir = match a.status.to_uppercase().as_str() {
                "LUNAS" => "LUNAS",
                "TUNGGAKAN" => "GAGAL BAYAR",
                "-" => "BELUM JATUH TEMPO",
                _ => "UNKNOWN",
            };
            (
                status_akhir.to_string(),
                a.tgl_jatuh_tempo.clone(),
                a.tgl_bayar.clone(),
                a.hari_telat,
                a.nominal,
                String::new(),
            )
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Pemakaian: cek_status <nasabah.csv> [out.csv]");
        eprintln!("CSV input: header wajib `no_rek,nama,angsuran_ke`");
        std::process::exit(1);
    }
    let out = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "status_nasabah.csv".into());

    // Login
    let cfg = ClientConfig::from_env()?;
    let mut c = RjssClient::new(cfg)?;
    c.authenticate().await?;
    println!("✓ Login OK");

    // Baca CSV
    let mut daftar: Vec<(String, String, i32)> = Vec::new();
    let mut rdr = csv::Reader::from_path(&args[1])?;
    for rec in rdr.deserialize::<HashMap<String, String>>() {
        let m = rec?;
        let no = m.get("no_rek").cloned().unwrap_or_default();
        let nama = m.get("nama").cloned().unwrap_or_default();
        let angsuran = m
            .get("angsuran_ke")
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        if !no.trim().is_empty() && angsuran > 0 {
            daftar.push((no.trim().to_string(), nama, angsuran));
        }
    }
    println!("✓ {} nasabah dimuat\n", daftar.len());

    // Proses satu per satu
    let mut hasil: Vec<Hasil> = Vec::new();
    for (i, (no, nama, angsuran)) in daftar.iter().enumerate() {
        print!("  [{}/{}] {} ... ", i + 1, daftar.len(), no);

        let mut args = HashMap::new();
        args.insert(ARG_KEY.to_string(), no.clone());

        match c.call_method(METHOD, Some(args)).await {
            Ok(raw) => match serde_json::from_str::<Envelope>(&raw) {
                Ok(env) => {
                    let (status, tgl_jt, tgl_bayar, telat, nominal, catatan) =
                        klasifikasi(*angsuran, &env.message);
                    println!("→ {}", status);
                    hasil.push(Hasil {
                        no_rek: no.clone(),
                        nama: nama.clone(),
                        angsuran_ke: *angsuran,
                        status_akhir: status,
                        tgl_jatuh_tempo: tgl_jt,
                        tgl_bayar,
                        hari_telat: telat,
                        nominal,
                        catatan,
                    });
                }
                Err(e) => {
                    println!("✗ parse error");
                    hasil.push(Hasil {
                        no_rek: no.clone(),
                        nama: nama.clone(),
                        angsuran_ke: *angsuran,
                        status_akhir: "ERROR".into(),
                        tgl_jatuh_tempo: "-".into(),
                        tgl_bayar: "-".into(),
                        hari_telat: 0,
                        nominal: 0.0,
                        catatan: format!("Parse: {}", e),
                    });
                }
            },
            Err(e) => {
                println!("✗ fetch error: {}", e);
                hasil.push(Hasil {
                    no_rek: no.clone(),
                    nama: nama.clone(),
                    angsuran_ke: *angsuran,
                    status_akhir: "ERROR".into(),
                    tgl_jatuh_tempo: "-".into(),
                    tgl_bayar: "-".into(),
                    hari_telat: 0,
                    nominal: 0.0,
                    catatan: format!("Fetch: {}", e),
                });
            }
        }

        // Jeda kecil biar tidak kena rate limit
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Tulis CSV output
    let mut w = csv::Writer::from_path(&out)?;
    for h in &hasil {
        w.serialize(h)?;
    }
    w.flush()?;

    // Ringkasan
    let mut ring: std::collections::BTreeMap<&str, usize> = Default::default();
    for h in &hasil {
        *ring.entry(h.status_akhir.as_str()).or_default() += 1;
    }

    println!("\n═══ RINGKASAN ═══");
    for (k, v) in &ring {
        println!("  {:20} : {}", k, v);
    }
    println!("\n✓ Laporan: {}", out);

    Ok(())
}
