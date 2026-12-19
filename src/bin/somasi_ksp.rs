
use librjss::{ClientConfig, RjssClient};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DOCTYPE: &str = "Somasi KSP";
const MASTER_DOCTYPE: &str = "Master Data Nasabah";

#[derive(Debug, Clone)]
struct InputRow {
    csv_row: usize,
    payload: SomasiPayload,
}

#[derive(Debug, Clone, Serialize)]
struct SomasiPayload {
    tipe_somasi: String,
    no_perjanjian: String,
    jangka_waktu: String,
}

#[derive(Debug, Serialize)]
struct Hasil {
    baris_csv: usize,
    no_perjanjian: String,
    tipe_somasi: String,
    jangka_waktu: String,
    status: String,
    doc_name: String,
    error: String,
}

struct Args {
    input: PathBuf,
    output: PathBuf,
    execute: bool,
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(
        ErrorKind::InvalidInput,
        message.into(),
    ))
}

fn usage() {
    println!(
        "Pemakaian:
  cargo run --release --bin somasi_ksp -- <input.csv> [OPTIONS]

Options:
  --execute       Membuat dokumen di JSS
  --out <FILE>    Lokasi laporan CSV
  -h, --help      Menampilkan bantuan

Default:
  Dry-run (tidak membuat dokumen)

Contoh:
  cargo run --release --bin somasi_ksp -- somasi.csv

  cargo run --release --bin somasi_ksp -- somasi.csv --execute

  cargo run --release --bin somasi_ksp -- somasi.csv --execute --out hasil.csv
"
    );
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);

    let mut input = None;
    let mut output = PathBuf::from("somasi_ksp_report.csv");
    let mut execute = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }

            "--execute" => {
                execute = true;
            }

            "--out" => {
                let value = args
                    .next()
                    .ok_or_else(|| invalid("--out membutuhkan nama file"))?;

                output = PathBuf::from(value);
            }

            value if value.starts_with('-') => {
                return Err(invalid(format!(
                    "Argument tidak dikenal: {value}"
                )));
            }

            value => {
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err(invalid(
                        "Hanya satu file input CSV yang diperbolehkan",
                    ));
                }
            }
        }
    }

    let input = input.ok_or_else(|| {
        invalid("File input wajib diberikan. Gunakan --help.")
    })?;

    Ok(Args {
        input,
        output,
        execute,
    })
}

// ============================================================
// CSV VALIDATION
// ============================================================

fn normalize_header(value: &str) -> String {
    let value = value
        .trim_start_matches('\u{feff}')
        .trim()
        .to_lowercase();

    let mut result = String::new();

    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            result.push(character);
        } else if !result.is_empty() && !result.ends_with('_') {
            result.push('_');
        }
    }

    result.trim_matches('_').to_string()
}

fn find_column(
    headers: &[String],
    aliases: &[&str],
    label: &str,
) -> Result<usize, Box<dyn Error>> {
    let matches: Vec<usize> = headers
        .iter()
        .enumerate()
        .filter_map(|(index, header)| {
            if aliases.iter().any(|alias| *alias == header.as_str()) {
                Some(index)
            } else {
                None
            }
        })
        .collect();

    match matches.as_slice() {
        [index] => Ok(*index),

        [] => Err(invalid(format!(
            "Kolom wajib tidak ditemukan: {label}"
        ))),

        _ => Err(invalid(format!(
            "Kolom {label} ambigu. Gunakan hanya satu nama kolom."
        ))),
    }
}

fn normalize_tipe(value: &str) -> Option<String> {
    match value.trim().to_lowercase().as_str() {
        "normal" => Some("Normal".to_string()),
        "penggelapan" => Some("Penggelapan".to_string()),
        _ => None,
    }
}

fn read_rows(path: &Path) -> Result<Vec<InputRow>, Box<dyn Error>> {
    if !path.is_file() {
        return Err(invalid(format!(
            "File input tidak ditemukan: {}",
            path.display()
        )));
    }

    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("File input harus menggunakan ekstensi .csv"));
    }

    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .flexible(false)
        .from_path(path)?;

    let headers: Vec<String> = reader
        .headers()?
        .iter()
        .map(normalize_header)
        .collect();

    // Pastikan header tidak kosong atau duplikat.
    let mut unique_headers = HashSet::new();

    for header in &headers {
        if header.is_empty() {
            return Err(invalid("CSV memiliki header kosong"));
        }

        if !unique_headers.insert(header.clone()) {
            return Err(invalid(format!(
                "Header CSV duplikat: {header}"
            )));
        }
    }

    let tipe_idx = find_column(
        &headers,
        &["type_somasi", "tipe_somasi", "tipe", "type"],
        "Type Somasi",
    )?;

    let perjanjian_idx = find_column(
        &headers,
        &["no_perjanjian", "nomor_perjanjian"],
        "No Perjanjian",
    )?;

    let jangka_idx = find_column(
        &headers,
        &["jangka_waktu", "jangka"],
        "Jangka Waktu",
    )?;

    let mut rows = Vec::new();

    let mut unique_records: HashSet<(String, String, String)> =
        HashSet::new();

    for (index, record) in reader.records().enumerate() {
        let record = record?;
        let csv_row = index + 2;

        if record.iter().all(|value| value.trim().is_empty()) {
            continue;
        }

        let tipe_raw = record.get(tipe_idx).unwrap_or("").trim();

        let tipe_somasi = normalize_tipe(tipe_raw)
            .ok_or_else(|| {
                invalid(format!(
                    "Baris {csv_row}: Type Somasi tidak valid: {tipe_raw}"
                ))
            })?;

        let no_perjanjian = record
            .get(perjanjian_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        if no_perjanjian.is_empty() {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian kosong"
            )));
        }

        if no_perjanjian.chars().count() > 140 {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian melebihi 140 karakter"
            )));
        }

        if no_perjanjian.chars().any(char::is_control) {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian mengandung karakter kontrol"
            )));
        }

        let jangka_raw = record
            .get(jangka_idx)
            .unwrap_or("")
            .trim();

        let jangka: u8 = jangka_raw.parse()
            .map_err(|_| {
                invalid(format!(
                    "Baris {csv_row}: Jangka Waktu harus berupa angka 1-7"
                ))
            })?;

        if !(1..=7).contains(&jangka) {
            return Err(invalid(format!(
                "Baris {csv_row}: Jangka Waktu harus antara 1-7"
            )));
        }

        let payload = SomasiPayload {
            tipe_somasi,
            no_perjanjian,
            jangka_waktu: jangka.to_string(),
        };

        // Cegah dua baris dengan kombinasi data identik.
        let key = (
            payload.no_perjanjian.clone(),
            payload.tipe_somasi.clone(),
            payload.jangka_waktu.clone(),
        );

        if !unique_records.insert(key) {
            return Err(invalid(format!(
                "Baris {csv_row}: Data duplikat ditemukan untuk {}",
                payload.no_perjanjian
            )));
        }

        rows.push(InputRow {
            csv_row,
            payload,
        });
    }

    if rows.is_empty() {
        return Err(invalid("CSV tidak memiliki data yang bisa diproses"));
    }

    Ok(rows)
}

// ============================================================
// OUTPUT SAFETY
// ============================================================

fn validate_output_path(
    input: &Path,
    output: &Path,
) -> Result<(), Box<dyn Error>> {
    if output.exists() {
        return Err(invalid(format!(
            "File laporan sudah ada: {}\nGunakan nama output berbeda.",
            output.display()
        )));
    }

    if !output
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("File laporan harus menggunakan ekstensi .csv"));
    }

    let input_absolute = fs::canonicalize(input)?;

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    let parent_absolute = fs::canonicalize(parent)?;

    let filename = output
        .file_name()
        .ok_or_else(|| invalid("Nama file output tidak valid"))?;

    let output_absolute = parent_absolute.join(filename);

    if input_absolute == output_absolute {
        return Err(invalid(
            "Input dan output tidak boleh menggunakan file yang sama",
        ));
    }

    Ok(())
}

fn create_report(
    path: &Path,
) -> Result<csv::Writer<File>, Box<dyn Error>> {
    // create_new: tidak akan menimpa file yang sudah ada.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(file);

    writer.write_record([
        "baris_csv",
        "no_perjanjian",
        "tipe_somasi",
        "jangka_waktu",
        "status",
        "doc_name",
        "error",
    ])?;

    writer.flush()?;

    Ok(writer)
}

fn write_result(
    writer: &mut csv::Writer<File>,
    result: &Hasil,
) -> Result<(), Box<dyn Error>> {
    writer.serialize(result)?;
    writer.flush()?;

    Ok(())
}

// ============================================================
// JSS RESPONSE VALIDATION
// ============================================================

fn extract_names(raw: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let value: Value = serde_json::from_str(raw)?;

    let data = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid("Respons JSS tidak memiliki data array yang valid")
        })?;

    let mut names = Vec::new();

    for item in data {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                invalid("Respons JSS memiliki record tanpa nama dokumen")
            })?;

        names.push(name.to_string());
    }

    Ok(names)
}

fn extract_doc_name(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw).ok()?;

    value
        .pointer("/data/name")
        .and_then(Value::as_str)
        .or_else(|| value.get("name").and_then(Value::as_str))
        .filter(|name| !name.is_empty())
        .map(String::from)
}

// ============================================================
// JSS PREFLIGHT VALIDATION
// ============================================================

async fn master_record_exists(
    client: &RjssClient,
    no_perjanjian: &str,
) -> Result<bool, Box<dyn Error>> {
    let raw = client
        .doctype(MASTER_DOCTYPE)
        .filter("name", "=", no_perjanjian)
        .fields(vec!["name"])
        .limit(1)
        .execute_raw()
        .await?;

    let names = extract_names(&raw)?;

    Ok(!names.is_empty())
}

async fn existing_somasi(
    client: &RjssClient,
    payload: &SomasiPayload,
) -> Result<Vec<String>, Box<dyn Error>> {
    let raw = client
        .doctype(DOCTYPE)
        .filter("no_perjanjian", "=", &payload.no_perjanjian)
        .filter("tipe_somasi", "=", &payload.tipe_somasi)
        .filter("jangka_waktu", "=", &payload.jangka_waktu)
        .fields(vec!["name"])
        .limit(2)
        .execute_raw()
        .await?;

    extract_names(&raw)
}

async fn preflight(
    client: &RjssClient,
    rows: &[InputRow],
) -> Result<(), Box<dyn Error>> {
    println!("\n========== PREFLIGHT ==========");

    if !client.can_read(MASTER_DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Master Data Nasabah",
        ));
    }

    if !client.can_read(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Somasi KSP",
        ));
    }

    if !client.can_create(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki izin membuat Somasi KSP",
        ));
    }

    println!("✓ Permission OK");

    let mut checked_master = HashSet::new();

    for row in rows {
        let payload = &row.payload;

        if checked_master.insert(payload.no_perjanjian.clone()) {
            let exists = master_record_exists(
                client,
                &payload.no_perjanjian,
            )
            .await?;

            if !exists {
                return Err(invalid(format!(
                    "Baris {}: Nomor perjanjian tidak ditemukan di Master Data Nasabah: {}",
                    row.csv_row,
                    payload.no_perjanjian
                )));
            }
        }

        let existing = existing_somasi(client, payload).await?;

        if !existing.is_empty() {
            return Err(invalid(format!(
                "Baris {}: Somasi dengan kombinasi data ini sudah ada. Dokumen: {}",
                row.csv_row,
                existing.join(", ")
            )));
        }

        println!(
            "✓ Baris {} | {}",
            row.csv_row,
            payload.no_perjanjian
        );
    }

    println!("✓ Seluruh preflight berhasil");
    println!("===============================");

    Ok(())
}

// ============================================================
// EXECUTION CONFIRMATION
// ============================================================

fn confirm_execution(total: usize) -> Result<bool, Box<dyn Error>> {
    let confirmation = format!("BUAT {total} SOMASI");

    println!();
    println!("PERHATIAN:");
    println!("Program akan membuat {total} dokumen Somasi KSP.");
    println!("Operasi ini tidak memiliki rollback otomatis.");
    println!();
    println!("Untuk melanjutkan, ketik persis:");
    println!("{confirmation}");
    print!("Konfirmasi: ");

    io::stdout().flush()?;

    let mut answer = String::new();

    let bytes = io::stdin().read_line(&mut answer)?;

    if bytes == 0 {
        return Ok(false);
    }

    Ok(answer.trim() == confirmation)
}

// ============================================================
// DOCUMENT CREATION
// ============================================================

async fn execute_rows(
    client: &RjssClient,
    rows: &[InputRow],
    writer: &mut csv::Writer<File>,
) -> Result<usize, Box<dyn Error>> {
    let mut created = 0;

    for (index, row) in rows.iter().enumerate() {
        let payload = &row.payload;

        print!(
            "[{}/{}] {} | {} | {} ... ",
            index + 1,
            rows.len(),
            payload.tipe_somasi,
            payload.no_perjanjian,
            payload.jangka_waktu
        );

        // create_doc merupakan operasi POST.
        // Jangan lanjutkan batch apabila hasilnya tidak jelas.
        match client.create_doc(DOCTYPE, payload).await {
            Ok(raw) => {
                let Some(doc_name) = extract_doc_name(&raw) else {
                    let result = Hasil {
                        baris_csv: row.csv_row,
                        no_perjanjian: payload.no_perjanjian.clone(),
                        tipe_somasi: payload.tipe_somasi.clone(),
                        jangka_waktu: payload.jangka_waktu.clone(),
                        status: "CREATED_UNCONFIRMED".to_string(),
                        doc_name: "-".to_string(),
                        error: "POST berhasil tetapi nama dokumen tidak ditemukan dalam respons. Batch dihentikan.".to_string(),
                    };

                    println!("WARNING: Respons tidak lengkap");

                    write_result(writer, &result)?;

                    return Err(invalid(
                        "Hasil pembuatan tidak dapat diverifikasi. Batch dihentikan.",
                    ));
                };

                let result = Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: "CREATED".to_string(),
                    doc_name: doc_name.clone(),
                    error: String::new(),
                };

                write_result(writer, &result)?;

                println!("✓ {}", doc_name);

                created += 1;
            }

            Err(error) => {
                // Request gagal tidak selalu berarti server belum
                // membuat dokumen. Periksa kembali sebelum berhenti.
                let reconciliation = existing_somasi(client, payload).await;

                let (status, doc_name, detail) = match reconciliation {
                    Ok(names) if names.len() == 1 => (
                        "CREATED_UNCONFIRMED",
                        names[0].clone(),
                        "Dokumen ditemukan setelah request error.".to_string(),
                    ),

                    Ok(names) if names.len() > 1 => (
                        "DUPLICATE_POSSIBLE",
                        names.join(";"),
                        "Lebih dari satu dokumen ditemukan setelah request error.".to_string(),
                    ),

                    Ok(_) => (
                        "OUTCOME_UNKNOWN",
                        "-".to_string(),
                        "Dokumen tidak ditemukan saat pemeriksaan ulang. Hasil request tetap tidak dapat dipastikan.".to_string(),
                    ),

                    Err(check_error) => (
                        "OUTCOME_UNKNOWN",
                        "-".to_string(),
                        format!(
                            "Pemeriksaan ulang juga gagal: {check_error}"
                        ),
                    ),
                };

                let result = Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: status.to_string(),
                    doc_name,
                    error: format!("{error}; {detail}"),
                };

                println!("✗ {}", error);

                write_result(writer, &result)?;

                eprintln!(
                    "\nBATCH DIHENTIKAN pada baris CSV {}.",
                    row.csv_row
                );

                eprintln!(
                    "Jangan langsung menjalankan ulang CSV yang sama."
                );

                return Err(invalid(format!(
                    "Hasil request tidak pasti. Periksa laporan dan JSS. Status: {status}"
                )));
            }
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    Ok(created)
}

// ============================================================
// MAIN
// ============================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;

    // Seluruh CSV divalidasi sebelum koneksi JSS.
    let rows = read_rows(&args.input)?;

    validate_output_path(&args.input, &args.output)?;

    println!("========== SOMASI KSP ==========");
    println!("Input  : {}", args.input.display());
    println!("Output : {}", args.output.display());
    println!("Total  : {}", rows.len());
    println!("Mode   : {}", if args.execute {
        "EXECUTE"
    } else {
        "DRY-RUN"
    });
    println!("================================");

    // Default: dry-run. Tidak ada koneksi atau POST.
    if !args.execute {
        let mut writer = create_report(&args.output)?;

        println!("\nDRY-RUN: Tidak ada dokumen yang dibuat.\n");

        for row in &rows {
            let payload = &row.payload;

            println!(
                "[{}] {} | {} | {}",
                row.csv_row,
                payload.tipe_somasi,
                payload.no_perjanjian,
                payload.jangka_waktu
            );

            write_result(
                &mut writer,
                &Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: "DRY_RUN".to_string(),
                    doc_name: String::new(),
                    error: String::new(),
                },
            )?;
        }

        println!("\n✓ Dry-run selesai");
        println!("✓ Laporan: {}", args.output.display());

        return Ok(());
    }

    // ========================================================
    // ENVIRONMENT SAFETY
    // ========================================================

    let mut config = ClientConfig::from_env()?;

    // Wajib HTTPS.
    if config.base_url.scheme() != "https" {
        return Err(invalid(
            "Execution hanya diperbolehkan melalui HTTPS",
        ));
    }

    // Jangan menerima sertifikat TLS yang tidak valid.
    if config.insecure_ssl {
        return Err(invalid(
            "JSS_INSECURE_SSL tidak boleh aktif untuk execution",
        ));
    }

    // Pastikan identitas instance JSS sudah dikunci.
    let expected_site = config
        .expected_sitename
        .as_deref()
        .unwrap_or("")
        .trim();

    if expected_site.is_empty() {
        return Err(invalid(
            "JSS_EXPECTED_SITENAME wajib diisi sebelum execution",
        ));
    }

    // Read-only guard harus dimatikan secara eksplisit
    // melalui environment untuk mengizinkan pembuatan dokumen.
    if config.readonly_guard {
        return Err(invalid(
            "Read-only guard masih aktif. \
             Set JSS_READONLY_GUARD=false secara eksplisit \
             sebelum execution.",
        ));
    }

    let mut client = RjssClient::new(config)?;

    client.authenticate().await?;

    println!(
        "\n✓ Login OK: {}",
        client.base_url()
    );

    if client.is_readonly_guard_on() {
        return Err(invalid(
            "Read-only guard masih aktif pada client",
        ));
    }

    // Verifikasi permission dan seluruh referensi.
    preflight(&client, &rows).await?;

    // Konfirmasi manual wajib.
    if !confirm_execution(rows.len())? {
        println!("\nDibatalkan. Tidak ada dokumen yang dibuat.");
        return Ok(());
    }

    // File dibuat setelah semua validasi dan konfirmasi.
    // create_new mencegah penimpaan laporan sebelumnya.
    let mut writer = create_report(&args.output)?;

    println!("\n========== EXECUTION ==========");

    let created = execute_rows(
        &client,
        &rows,
        &mut writer,
    )
    .await?;

    println!("\n========== SELESAI ==========");
    println!("Total   : {}", rows.len());
    println!("Created : {}", created);
    println!("Error   : {}", rows.len() - created);
    println!("Laporan : {}", args.output.display());
    println!("==============================");

    Ok(())
}
