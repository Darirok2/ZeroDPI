use std::path::PathBuf;
use zerodpi_setup_lib::payload::pack_directory;

fn main() {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--input" => input = args.next().map(PathBuf::from),
            "--output" => output = args.next().map(PathBuf::from),
            other => {
                eprintln!("Неизвестный аргумент: {other}");
                std::process::exit(1);
            }
        }
    }

    let (Some(input_dir), Some(output_file)) = (input, output) else {
        eprintln!("Использование: packager --input <dir> --output <file.zdpak>");
        std::process::exit(1);
    };

    match pack_directory(&input_dir, &output_file) {
        Ok(count) => {
            println!("Packed {count} files into {}", output_file.display());
        }
        Err(err) => {
            eprintln!("Ошибка упаковки: {err}");
            std::process::exit(1);
        }
    }
}
