use crate::{
    app::{App, Request},
    store::invalid,
};
use sentineltrace::portable;
use serde_json::json;
use std::{
    env,
    ffi::OsString,
    io,
    path::PathBuf,
    time::{Duration, Instant},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::{Icon, WindowBuilder},
};
use wry::{WebContext, WebViewBuilder, WebViewBuilderExtWindows, http::Response};

const ORIGIN: &str = "https://sentinel.localhost/";
const HELP: &str = "sentineltrace-desktop.exe [--portable] [--db FILE] [--open FILE] [--dns-port N] [--exceptions FILE] [--intel FILE]";

fn init(args: Vec<OsString>) -> io::Result<App> {
    let flag = args.first().is_some_and(|a| a == "--portable");
    let args = if flag { &args[1..] } else { &args[..] };
    let data = if flag || portable::enabled()? {
        Some(portable::data(true)?)
    } else {
        None
    };
    let mut database = None;
    let mut intel = None;
    let (mut file, mut dns, mut policy) = (None, None, None);
    for pair in args.chunks(2) {
        if pair.len() != 2 {
            return Err(invalid(HELP));
        }
        let value = &pair[1];
        match pair[0].to_str() {
            Some("--db") if database.is_none() => {
                database = Some(if value == "@portable" || value == "@vault" {
                    portable::data(true)?;
                    portable::resolve(&value.to_string_lossy())?
                } else {
                    std::path::absolute(value)?
                })
            }
            Some("--intel") if intel.is_none() => intel = Some(PathBuf::from(value)),
            Some("--open") if file.is_none() => file = Some(PathBuf::from(value)),
            Some("--dns-port") if dns.is_none() => {
                dns = Some(
                    value
                        .to_string_lossy()
                        .parse::<u16>()
                        .map_err(|_| invalid(HELP))?,
                )
            }
            Some("--exceptions") if policy.is_none() => policy = Some(PathBuf::from(value)),
            _ => return Err(invalid(HELP)),
        }
    }
    let path = if let Some(custom) = database {
        custom
    } else {
        let dir = data
            .clone()
            .or_else(|| env::var_os("LOCALAPPDATA").map(|v| PathBuf::from(v).join("SentinelTrace")))
            .ok_or_else(|| {
                invalid(crate::locale::label(
                    "請用 --db 指定本機資料庫路徑。",
                    "Use --db to specify the local database path.",
                ))
            })?;
        sentineltrace::vault::preferred(&dir)?
    };
    let mut app = App::new(path, data);
    if let Some(path) = intel {
        app.load_intel(&path)?
    }
    if let Some(path) = policy {
        app.load_policy(Some(&path))?
    }
    if let Some(path) = file {
        app.open(path, dns)?
    } else if dns.is_some() {
        return Err(invalid(HELP));
    } else if app.start_with_demo() {
        app.demo()?
    }
    Ok(app)
}

fn icon() -> Option<Icon> {
    let mut pixels = Vec::with_capacity(64 * 64 * 4);
    let points = [
        (8., 33.),
        (19., 33.),
        (25., 19.),
        (33., 46.),
        (40., 27.),
        (44., 33.),
        (56., 33.),
    ];
    for y in 0..64 {
        for x in 0..64 {
            let (a, b) = (x as f32, y as f32);
            let radius = (a - 31.5).abs().max(22.) - 22.;
            let corner = (b - 31.5).abs().max(22.) - 22.;
            let visible = radius * radius + corner * corner < 100.;
            let line = points.windows(2).any(|p| {
                let (x, y) = p[0];
                let (u, v) = (p[1].0 - x, p[1].1 - y);
                let t = (((a - x) * u + (b - y) * v) / (u * u + v * v)).clamp(0., 1.);
                (a - x - t * u).powi(2) + (b - y - t * v).powi(2) < 5.
            });
            pixels.extend_from_slice(&if !visible {
                [0, 0, 0, 0]
            } else if line {
                [83, 235, 198, 255]
            } else {
                [16, 38, 56, 255]
            });
        }
    }
    Icon::from_rgba(pixels, 64, 64).ok()
}

// WebView2 can retain its singleton lock for several seconds after WM_CLOSE.
// Reuse the first unlocked private profile. Never delete a browser lock or
// touch a live profile. Bound the number of alternate cache directories.
fn runtime_profile(base: PathBuf) -> PathBuf {
    use std::os::windows::fs::OpenOptionsExt;
    // A burst of restarts can occupy every slot. Briefly recheck the
    // oldest locks before handing control back to WebView2's own wait.
    let deadline = Instant::now() + Duration::from_millis(1250);
    loop {
        for slot in 0..12 {
            let dir = if slot == 0 {
                base.clone()
            } else {
                base.join(format!("Runtime-{slot}"))
            };
            let lock = dir.join("EBWebView").join("lockfile");
            match std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(lock)
            {
                Err(e) if e.raw_os_error() == Some(32) => continue,
                _ => return dir,
            }
        }
        if Instant::now() >= deadline {
            return base;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

pub fn run(args: Vec<OsString>) -> Result<(), Box<dyn std::error::Error>> {
    let mut app = init(args)?;
    let event_loop = EventLoopBuilder::<String>::with_user_event().build();
    let window = WindowBuilder::new()
        .with_title(concat!(
            "SentinelTrace Desktop · ",
            env!("CARGO_PKG_VERSION")
        ))
        .with_window_icon(icon())
        .with_inner_size(LogicalSize::new(1376., 878.))
        .with_min_inner_size(LogicalSize::new(900., 600.))
        .with_visible(false)
        .build(&event_loop)?;
    if let Some(monitor) = window.current_monitor() {
        let size = monitor.size().to_logical::<f64>(monitor.scale_factor());
        if size.width < 1430. || size.height < 960. {
            window.set_maximized(true)
        } else {
            window.set_outer_position(tao::dpi::LogicalPosition::new(
                (size.width - 1376.) / 2.,
                (size.height - 940.) / 2.,
            ));
        }
    }
    let proxy = event_loop.create_proxy();
    let profile = app
        .portable
        .as_ref()
        .map(|dir| dir.join("WebView2"))
        .unwrap_or_else(|| {
            env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(env::temp_dir)
                .join("SentinelTrace")
                .join("DesktopWebView")
        });
    // Keep WebView2 private. Persist only fixed, empty preference markers.
    let prefs = profile.join("Appearance");
    let lang = if prefs.join("en").is_file() {
        "en"
    } else if prefs.join("zh-HK").is_file() {
        "zh-HK"
    } else {
        ""
    };
    crate::locale::select(lang);
    let lang = crate::locale::label("zh-HK", "en");
    let init = format!(
        "window.appearance=['{lang}',{}];",
        prefs.join("dark").is_file()
    );
    let mut context = WebContext::new(Some(runtime_profile(profile)));
    let view=WebViewBuilder::new_with_web_context(&mut context)
        .with_incognito(true)
        .with_initialization_script(&init)
        .with_additional_browser_args("--disable-background-networking --disable-sync")
        .with_general_autofill_enabled(false)
        .with_default_context_menus(false)
        .with_browser_accelerator_keys(false)
        .with_hotkeys_zoom(false)
        .with_devtools(false)
        .with_https_scheme(true)
        .with_permission_handler(|_|wry::PermissionResponse::Deny)
        .with_download_started_handler(|_,_|false)
        .with_new_window_req_handler(|_,_|wry::NewWindowResponse::Deny)
        .with_drag_drop_handler(|_|true)
        .with_navigation_handler(|url|url==ORIGIN)
        .with_custom_protocol("sentinel".into(),|_,request|{
            let path=request.uri().path();
            let (mime,data):(&str,&[u8])=match path{
                "/"=>("text/html",include_bytes!("../ui/index.html")),
                "/app.css"=>("text/css",include_bytes!("../ui/app.css")),
                "/protection.css"=>("text/css",include_bytes!("../ui/protection.css")),
                "/protection.js"=>("application/javascript",include_bytes!("../ui/protection.js")),
                "/integrations.css"=>("text/css",include_bytes!("../ui/integrations.css")),
                "/integrations.js"=>("application/javascript",include_bytes!("../ui/integrations.js")),
                "/intel.css"=>("text/css",include_bytes!("../ui/intel.css")),
                "/intel.js"=>("application/javascript",include_bytes!("../ui/intel.js")),
                "/reputation.css"=>("text/css",include_bytes!("../ui/reputation.css")),
                "/reputation.js"=>("application/javascript",include_bytes!("../ui/reputation.js")),
                "/history.css"=>("text/css",include_bytes!("../ui/history.css")),
                "/history.js"=>("application/javascript",include_bytes!("../ui/history.js")),
                "/core.js"=>("application/javascript",include_bytes!("../ui/core.js")),
                "/dashboard.js"=>("application/javascript",include_bytes!("../ui/dashboard.js")),
                "/explorer.js"=>("application/javascript",include_bytes!("../ui/explorer.js")),
                "/packet.js"=>("application/javascript",include_bytes!("../ui/packet.js")),
                "/analysis.js"=>("application/javascript",include_bytes!("../ui/analysis.js")),
                "/dialogs.js"=>("application/javascript",include_bytes!("../ui/dialogs.js")),
                "/english.js"=>("application/javascript",include_bytes!("../ui/english.js")),
                "/locale.js"=>("application/javascript",include_bytes!("../ui/locale.js")),
                "/theme.css"=>("text/css",include_bytes!("../ui/theme.css")),
                "/app.js"=>("application/javascript",include_bytes!("../ui/app.js")),
                "/filter.js"=>("application/javascript",include_bytes!("../ui/filter.js")),
                _=>return Response::builder().status(404).body(Vec::new().into()).unwrap()
            };
            Response::builder().header("Content-Type",format!("{mime};charset=utf-8"))
                .header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'")
                .header("Cache-Control","no-store")
                .header("X-Content-Type-Options","nosniff").body(data.into()).unwrap()
        })
        .with_ipc_handler(move|r|{
            if r.uri()!=ORIGIN || r.body().len()>512*1024 {return}
            let flags = match r.body().as_str(){
                "ui:en"=>{crate::locale::select("en");[("en",true),("zh-HK",false)]},
                "ui:zh-HK"=>{crate::locale::select("zh-HK");[("en",false),("zh-HK",true)]},
                "ui:dark"=>[("dark",true),("light",false)],
                "ui:light"=>[("dark",false),("light",true)],
                _=>{let _=proxy.send_event(r.into_body());return}
            };
            if std::fs::create_dir_all(&prefs).is_ok(){
                for (key,enabled) in flags{
                    if enabled {let _=std::fs::File::create_new(prefs.join(key));}
                    else {let _=std::fs::remove_file(prefs.join(key));}
                }
            }
        })
        .with_url("sentinel://localhost/")
        .build(&window)?;
    let mut view = Some(view);
    window.set_visible(true);
    let mut closing = false;
    event_loop.run(move |event, _, control| {
        if closing {
            *control = if app.busy() {
                ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(40))
            } else {
                drop(view.take());
                ControlFlow::Exit
            };
            return;
        }
        *control = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                app.begin_close();
                if app.busy() {
                    window.set_title(crate::locale::label("SentinelTrace · 正在停止收集","SentinelTrace · Stopping collection"));
                    closing = true;
                    *control = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(30))
                } else {
                    drop(view.take());
                    *control = ControlFlow::Exit
                }
            }
            Event::UserEvent(mut data) => {
                use zeroize::Zeroize;
                let req = serde_json::from_str::<Request>(&data);
                let from_history = match &req {
                    Ok(r) => matches!(r, Request::History { .. } | Request::HistoryPoll | Request::Restore { .. }),
                    Err(_) => serde_json::from_str::<serde_json::Value>(&data).is_ok_and(|v|
                        matches!(v["op"].as_str(), Some("history" | "history_poll" | "restore"))),
                };
                data.zeroize();
                let response = req
                    .map_err(|_| invalid(crate::locale::label("請檢查操作參數。","Check the command-line parameters.")))
                    .and_then(|req| app.handle(req, &window))
                    .unwrap_or_else(|e| {
                        json!({"type":"error","history":from_history,"message":if e.kind()==io::ErrorKind::AlreadyExists{
                        crate::locale::label("檔案已存在。請選擇新名稱，原有檔案未被改動。","File already exists. Choose a new name. The original file is unchanged.").to_owned()
                    }else{e.to_string()}})
                        .to_string()
                    });
                // Pass data as a quoted JSON string, never concatenate field
                // values into executable script or mark them as HTML.
                let arg = serde_json::to_string(&response).unwrap();
                if let Some(v) = &view {
                    let _ = v.evaluate_script(&format!("window.receive(JSON.parse({arg}))"));
                }
            }
            _ => {}
        }
    })
}
