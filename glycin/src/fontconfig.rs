use std::collections::BTreeSet;
use std::ffi::{CStr, c_char};
use std::path::PathBuf;
use std::ptr::NonNull;
use std::sync::OnceLock;

use fontconfig_sys as fc;
use fontconfig_sys::statics::LIB_RESULT;

/// What the UAPI Group's ELF dlopen metadata asks for, for who packages this
const NOTE: &[u8] = b"[{\"feature\":\"fontconfig\",\
    \"description\":\"Fonts for loaders that draw text\",\
    \"priority\":\"suggested\",\"soname\":[\"libfontconfig.so.1\"]}]\0";

#[repr(C, align(4))]
struct ElfNote {
    name_size: u32,
    desc_size: u32,
    kind: u32,
    name: [u8; 4],
    desc: [u8; NOTE.len()],
}

#[used]
#[unsafe(link_section = ".note.dlopen")]
static ELF_NOTE: ElfNote = ElfNote {
    name_size: 4,
    desc_size: NOTE.len() as u32,
    kind: 0x407c0c0a,
    name: *b"FDO\0",
    desc: *NOTE.first_chunk().unwrap(),
};

/// The directories that fontconfig uses, for the sandbox of a loader that draws
/// text
///
/// The library is opened for the first such loader, and needed for no other.
pub fn cached_paths() -> &'static Option<BTreeSet<PathBuf>> {
    static DIRS: OnceLock<Option<BTreeSet<PathBuf>>> = OnceLock::new();

    DIRS.get_or_init(dirs)
}

fn dirs() -> Option<BTreeSet<PathBuf>> {
    let lib = LIB_RESULT
        .as_ref()
        .inspect_err(|err| tracing::warn!("fontconfig: {err}"))
        .ok()?;

    unsafe {
        if (lib.FcInit)() != 1 {
            return None;
        }
        let config = NonNull::new((lib.FcConfigGetCurrent)())?.as_ptr();

        let mut paths = cache_dirs(lib, config)?;
        paths.append(&mut config_files_and_dirs(lib, config)?);
        paths.append(&mut font_dirs(lib, config)?);

        Some(paths)
    }
}

unsafe fn cache_dirs(lib: &fc::Fc, config: *mut fc::FcConfig) -> Option<BTreeSet<PathBuf>> {
    unsafe { str_list_to_set(lib, (lib.FcConfigGetCacheDirs)(config)) }
}

unsafe fn config_files_and_dirs(
    lib: &fc::Fc,
    config: *mut fc::FcConfig,
) -> Option<BTreeSet<PathBuf>> {
    unsafe {
        let config_dirs = str_list_to_set(lib, (lib.FcConfigGetConfigDirs)(config))?;
        let all_config_files = str_list_to_set(lib, (lib.FcConfigGetConfigFiles)(config))?;

        let mut config_files_without_confd = all_config_files
            .into_iter()
            .filter(|x| {
                x.parent()
                    .is_some_and(|p| !config_dirs.contains(p) && !config_dirs.contains(x))
            })
            .collect();

        let mut all_paths = config_dirs;
        all_paths.append(&mut config_files_without_confd);
        Some(all_paths)
    }
}

unsafe fn font_dirs(lib: &fc::Fc, config: *mut fc::FcConfig) -> Option<BTreeSet<PathBuf>> {
    unsafe {
        let font_dirs = str_list_to_set(lib, (lib.FcConfigGetFontDirs)(config))?;

        Some(
            font_dirs
                .into_iter()
                .filter(|x| !x.starts_with("/sw/"))
                .collect(),
        )
    }
}

unsafe fn str_list_to_set(lib: &fc::Fc, list: *mut fc::FcStrList) -> Option<BTreeSet<PathBuf>> {
    unsafe {
        let list = NonNull::new(list)?.as_ptr();
        let mut vec = BTreeSet::new();
        loop {
            let s = (lib.FcStrListNext)(list);
            if s.is_null() {
                break;
            } else if let Ok(cs) = CStr::from_ptr(s as *const c_char).to_str() {
                vec.insert(PathBuf::from(cs));
            } else {
                tracing::error!("fontconfig: Invalid path");
            }
        }

        (lib.FcStrListDone)(list);

        Some(vec)
    }
}
