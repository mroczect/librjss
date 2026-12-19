use librjss::{ClientConfig, RjssClient};
use serde::Serialize;
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DOCTYPE: &str = "Somasi KSP";
const PRINT_FORMAT: &str = "Somasi KSP";

#[derive(Debug)]
struct DownloadItem {
    csv_row: usize,
    no_perjanjian: String,
    nama_nasabah: String,
    doc_name: String,
    source_status: String,
    filename: String,
}

#[derive(Debug, Serialize)]
struct DownloadResult {
    baris_csv: usize,
    no_perjanjian: String,
    nama_nasabah: String,
    doc_name: String,
    status: String,
    bytes: usize,
    file_path: String,
    error: String,
}

struct Args {
    input: PathBuf,
    output_dir: PathBuf,
    report: PathBuf,
    dry_run: bool,
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(
        ErrorKind::InvalidInput,
        message.into(),
    ))
}

// ============================================================
// ARGUMENTS
// ============================================================

fn usage() {
    println!(
        "Pemakaian:
  download_somasi_pdf <report.csv> [OPTIONS]

Options:
  --out <DIR>       Folder PDF (default: pdf_somasi)
  --report <FILE>   Laporan download
  --dry-run         Simulasi tanpa download
  -h, --help        Bantuan

Contoh:
  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv --dry-run

  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv

  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv --out pdf_somasi
"
    );
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);

    let mut input = None;
    let mut output_dir = PathBuf::from("pdf_somasi");
    let mut report = PathBuf::from("download_somasi_report.csv");
    let mut dry_run = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }

            "--out" => {
                output_dir = PathBuf::from(
                    args.next().ok_or("--out membutuhkan nilai")?,
                );
            }

            "--report" => {
                report = PathBuf::from(
                    args.next().ok_or("--report membutuhkan nilai")?,
                );
            }

            "--dry-run" => {
                dry_run = true;
            }

            value if value.starts_with('-') => {
                return Err(invalid(format!(
                    "Argumen tidak dikenal: {value}"
                )));
            }

            value => {
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err(invalid(
                        "Hanya satu file input CSV diperbolehkan",
                    ));
                }
            }
        }
    }

    let input = input.ok_or("--input CSV wajib diberikan")?;

    Ok(Args {
        input,
        output_dir,
        report,
        dry_run,
    })
}

// ============================================================
// CSV
// ============================================================

fn normalize_header(value: &str) -> String {
    let mut result = String::new();

    for ch in value
        .trim_start_matches('\u{feff}')
        .trim()
        .to_lowercase()
        .chars()
    {
        if ch.is_ascii_alphanumeric() {
            result.push(ch);
        } else if !result.is_empty() && !result.ends_with('_') {
            result.push('_');
        }
    }

    result.trim_matches('_').to_string()
}

fn column_index(
    headers: &[String],
    name: &str,
) -> Result<usize, Box<dyn Error>> {
    let matches: Vec<usize> = headers
        .iter()
        .enumerate()
        .filter_map(|(index, header)| {
            (header == name).then_some(index)
        })
        .collect();

    match matches.as_slice() {
        [index] => Ok(*index),

        [] => Err(invalid(format!(
            "Kolom CSV tidak ditemukan: {name}"
        ))),

        _ => Err(invalid(format!(
            "Header CSV duplikat: {name}"
        ))),
    }
}

// ============================================================
// FILENAME
// ============================================================

fn sanitize_customer_name(value: &str) -> Result<String, Box<dyn Error>> {
    let mut result = String::new();

    for ch in value.trim().chars().take(120) {
        match ch {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => {
                result.push('-');
            }

            ch if ch.is_control() => {
                result.push('-');
            }

            ch if ch.is_whitespace() => {
                if !result.is_empty() && !result.ends_with(' ') {
                    result.push(' ');
                }
            }

            ch => {
                result.push(ch);
            }
        }
    }

    let result = result
        .trim()
        .trim_end_matches(['.', ' '])
        .to_string();

    if result.is_empty() {
        return Err(invalid("Nama nasabah kosong atau tidak valid"));
    }

    Ok(result)
}

fn build_filename(
    doc_name: &str,
    nama_nasabah: &str,
) -> Result<String, Box<dyn Error>> {
    // Contoh:
    // 0516/IB-DZH&P/JGD/XII/2026
    //
    // Hasil:
    // 0516

    let (no_urut, document_identifier) = doc_name
        .split_once('/')
        .ok_or_else(|| invalid(format!(
            "Format doc_name tidak valid: {doc_name}"
        )))?;

    let no_urut = no_urut.trim();

    if no_urut.is_empty()
        || !no_urut.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid(format!(
            "Nomor urut tidak valid pada doc_name: {doc_name}"
        )));
    }

    if document_identifier.trim().is_empty() {
        return Err(invalid(format!(
            "Identitas dokumen tidak lengkap: {doc_name}"
        )));
    }

    let nama = sanitize_customer_name(nama_nasabah)?;

    Ok(format!(
        "{no_urut} SOMASI {nama}.pdf"
    ))
}

// ============================================================
// READ CSV
// ============================================================

fn read_items(
    path: &Path,
) -> Result<Vec<DownloadItem>, Box<dyn Error>> {
    if !path.is_file() {
        return Err(invalid(format!(
            "CSV tidak ditemukan: {}",
            path.display()
        )));
    }

    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("Input harus berupa file CSV"));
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

    let mut unique_headers = HashSet::new();

    for header in &headers {
        if header.is_empty() || !unique_headers.insert(header.clone()) {
            return Err(invalid(
                "Header CSV kosong atau duplikat",
            ));
        }
    }

    let no_idx = column_index(&headers, "no_perjanjian")?;
    let nama_idx = column_index(&headers, "nama_nasabah")?;
    let doc_idx = column_index(&headers, "doc_name")?;
    let status_idx = column_index(&headers, "status")?;

    let mut items = Vec::new();

    let mut unique_documents = HashSet::new();
    let mut unique_filenames = HashSet::new();

    for (index, record) in reader.records().enumerate() {
        let record = record?;
        let csv_row = index + 2;

        if record.iter().all(|value| value.trim().is_empty()) {
            continue;
        }

        let source_status = record
            .get(status_idx)
            .unwrap_or("")
            .trim()
            .to_uppercase();

        let no_perjanjian = record
            .get(no_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let nama_nasabah = record
            .get(nama_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let doc_name = record
            .get(doc_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let filename = if source_status == "CREATED" {
            if no_perjanjian.is_empty() {
                return Err(invalid(format!(
                    "Baris {csv_row}: No Perjanjian kosong"
                )));
            }

            if nama_nasabah.is_empty() {
                return Err(invalid(format!(
                    "Baris {csv_row}: Nama Nasabah kosong"
                )));
            }

            if doc_name.is_empty() || doc_name == "-" {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name kosong"
                )));
            }

            if doc_name.chars().any(char::is_control) {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name mengandung karakter kontrol"
                )));
            }

            if doc_name.chars().count() > 140 {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name terlalu panjang"
                )));
            }

            if !unique_documents.insert(doc_name.clone()) {
                return Err(invalid(format!(
                    "Dokumen duplikat pada CSV: {doc_name}"
                )));
            }

            let filename = build_filename(
                &doc_name,
                &nama_nasabah,
            )?;

            if !unique_filenames.insert(filename.clone()) {
                return Err(invalid(format!(
                    "Nama file PDF duplikat: {filename}"
                )));
            }

            filename
        } else {
            String::new()
        };

        items.push(DownloadItem {
            csv_row,
            no_perjanjian,
            nama_nasabah,
            doc_name,
            source_status,
            filename,
        });
    }

    if items.is_empty() {
        return Err(invalid("CSV tidak memiliki data"));
    }

    Ok(items)
}

// ============================================================
// FILE SAFETY
// ============================================================

fn is_pdf(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }

    let header = &bytes[..bytes.len().min(1024)];

    header
        .windows(5)
        .any(|window| window == b"%PDF-")
}

fn write_pdf(
    path: &Path,
    bytes: &[u8],
) -> Result<(), io::Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all());

    if let Err(error) = result {
        drop(file);
        let _ = fs::remove_file(path);

        return Err(error);
    }

    Ok(())
}

// ============================================================
// REPORT PATH
// ============================================================

fn available_report_path(
    requested: &Path,
    input: &Path,
) -> Result<PathBuf, Box<dyn Error>> {
    let parent = requested
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    fs::create_dir_all(parent)?;

    let canonical_parent = fs::canonicalize(parent)?;
    let input_absolute = fs::canonicalize(input)?;

    let filename = requested
        .file_name()
        .ok_or("Nama laporan tidak valid")?;

    let original = canonical_parent.join(filename);

    if original == input_absolute {
        return Err(invalid(
            "File input dan laporan tidak boleh sama",
        ));
    }

    if !original.exists() {
        return Ok(original);
    }

    let stem = requested
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or("Nama laporan tidak valid")?;

    let extension = requested
        .extension()
        .and_then(|value| value.to_str());

    for number in 1..=9999 {
        let filename = match extension {
            Some(extension) if !extension.is_empty() => {
                format!("{stem}_{number:03}.{extension}")
            }

            _ => {
                format!("{stem}_{number:03}")
            }
        };

        let candidate = canonical_parent.join(filename);

        if candidate == input_absolute {
            return Err(invalid(
                "File laporan tidak boleh sama dengan file input",
            ));
        }

        if !candidate.exists() {
            return Ok(candidate);
        }
    }

    Err(invalid(
        "Tidak dapat menemukan nama file laporan yang tersedia",
    ))
}

// ============================================================
// REPORT
// ============================================================

fn create_report(
    path: &Path,
) -> Result<csv::Writer<File>, Box<dyn Error>> {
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
        "nama_nasabah",
        "doc_name",
        "status",
        "bytes",
        "file_path",
        "error",
    ])?;

    writer.flush()?;

    Ok(writer)
}

fn save_result(
    writer: &mut csv::Writer<File>,
    result: &DownloadResult,
) -> Result<(), Box<dyn Error>> {
    writer.serialize(result)?;
    writer.flush()?;

    Ok(())
}

fn save_item_result(
    writer: &mut csv::Writer<File>,
    item: &DownloadItem,
    status: &str,
    bytes: usize,
    file_path: &str,
    error: &str,
) -> Result<(), Box<dyn Error>> {
    let result = DownloadResult {
        baris_csv: item.csv_row,
        no_perjanjian: item.no_perjanjian.clone(),
        nama_nasabah: item.nama_nasabah.clone(),
        doc_name: item.doc_name.clone(),
        status: status.to_string(),
        bytes,
        file_path: file_path.to_string(),
        error: error.to_string(),
    };

    save_result(writer, &result)
}

// ============================================================
// MAIN DOWNLOAD
// ============================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;

    let items = read_items(&args.input)?;

    let report_path = available_report_path(
        &args.report,
        &args.input,
    )?;

    println!("========== DOWNLOAD SOMASI ==========");
    println!("Input  : {}", args.input.display());
    println!("Output : {}", args.output_dir.display());
    println!("Total  : {}", items.len());

    println!(
        "Mode   : {}",
        if args.dry_run {
            "DRY-RUN"
        } else {
            "DOWNLOAD"
        }
    );

    println!("======================================");

    // --------------------------------------------------------
    // DRY RUN
    // --------------------------------------------------------

    if args.dry_run {
        let mut writer = create_report(&report_path)?;

        for item in &items {
            let status = if item.source_status == "CREATED" {
                println!(
                    "[{}] {} -> {}",
                    item.csv_row,
                    item.no_perjanjian,
                    item.filename,
                );

                "DRY_RUN"
            } else {
                "SKIPPED_SOURCE_STATUS"
            };

            save_item_result(
                &mut writer,
                item,
                status,
                0,
                "",
                "",
            )?;
        }

        println!("\n✓ Dry-run selesai");
        println!("✓ Laporan: {}", report_path.display());

        return Ok(());
    }

    // --------------------------------------------------------
    // ENVIRONMENT SAFETY
    // --------------------------------------------------------

    fs::create_dir_all(&args.output_dir)?;

    let mut config = ClientConfig::from_env()?;

    if config.base_url.scheme() != "https" {
        return Err(invalid(
            "Download hanya diperbolehkan melalui HTTPS",
        ));
    }

    if config.insecure_ssl {
        return Err(invalid(
            "JSS_INSECURE_SSL tidak boleh aktif",
        ));
    }

    let expected_site = config
        .expected_sitename
        .as_deref()
        .unwrap_or("")
        .trim();

    if expected_site.is_empty() {
        return Err(invalid(
            "JSS_EXPECTED_SITENAME wajib dikonfigurasi",
        ));
    }

    // Download hanya menggunakan GET.
    // Read-only guard tetap aktif.
    config.readonly_guard = true;

    let mut client = RjssClient::new(config)?;

    client.authenticate().await?;

    println!("\n✓ Login OK");

    println!(
        "✓ Read-only guard: {}",
        client.is_readonly_guard_on()
    );

    if !client.can_read(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Somasi KSP",
        ));
    }

    println!("✓ Permission OK");

    // Laporan dibuat sebelum download dimulai.
    let mut writer = create_report(&report_path)?;

    let mut downloaded = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;

    // --------------------------------------------------------
    // PROCESS
    // --------------------------------------------------------

    for (index, item) in items.iter().enumerate() {
        if item.source_status != "CREATED" {
            println!(
                "[{}/{}] SKIP: {} ({})",
                index + 1,
                items.len(),
                item.no_perjanjian,
                item.source_status,
            );

            skipped += 1;

            save_item_result(
                &mut writer,
                item,
                "SKIPPED_SOURCE_STATUS",
                0,
                "",
                "",
            )?;

            continue;
        }

        let path = args.output_dir.join(&item.filename);

        print!(
            "[{}/{}] {} ... ",
            index + 1,
            items.len(),
            item.filename,
        );

        // Jangan download ulang jika file sudah tersedia.
        if path.exists() {
            println!("SKIP: file sudah ada");

            skipped += 1;

            save_item_result(
                &mut writer,
                item,
                "SKIPPED_EXISTS",
                0,
                &path.display().to_string(),
                "",
            )?;

            continue;
        }

        // Gunakan doc_name lengkap untuk meminta PDF ke JSS.
        //
        // Contoh:
        // 0516/IB-DZH&P/JGD/XII/2026
        //
        // Bukan:
        // 0516

        let result = client
            .download_pdf_kartu_piutang(
                DOCTYPE,
                &item.doc_name,
                PRINT_FORMAT,
                true,
            )
            .await;

        match result {
            Ok(bytes) => {
                if !is_pdf(&bytes) {
                    println!("ERROR: respons bukan PDF");

                    failed += 1;

                    save_item_result(
                        &mut writer,
                        item,
                        "INVALID_PDF",
                        bytes.len(),
                        "",
                        "Respons server bukan file PDF yang valid",
                    )?;
                } else {
                    match write_pdf(&path, &bytes) {
                        Ok(()) => {
                            println!(
                                "✓ {} bytes",
                                bytes.len(),
                            );

                            downloaded += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "DOWNLOADED",
                                bytes.len(),
                                &path.display().to_string(),
                                "",
                            )?;
                        }

                        Err(error)
                            if error.kind() == ErrorKind::AlreadyExists =>
                        {
                            println!(
                                "SKIP: file sudah dibuat proses lain"
                            );

                            skipped += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "SKIPPED_EXISTS",
                                0,
                                &path.display().to_string(),
                                "",
                            )?;
                        }

                        Err(error) => {
                            println!("ERROR: {}", error);

                            failed += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "FILE_ERROR",
                                bytes.len(),
                                "",
                                &error.to_string(),
                            )?;
                        }
                    }
                }
            }

            Err(error) => {
                println!("ERROR: {}", error);

                failed += 1;

                save_item_result(
                    &mut writer,
                    item,
                    "DOWNLOAD_ERROR",
                    0,
                    "",
                    &error.to_string(),
                )?;
            }
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // --------------------------------------------------------
    // SUMMARY
    // --------------------------------------------------------

    println!("\n========== RINGKASAN ==========");
    println!("Total      : {}", items.len());
    println!("Downloaded : {}", downloaded);
    println!("Skipped    : {}", skipped);
    println!("Failed     : {}", failed);
    println!("Folder     : {}", args.output_dir.display());
    println!("Laporan    : {}", report_path.display());
    println!("===============================");

    Ok(())
}
