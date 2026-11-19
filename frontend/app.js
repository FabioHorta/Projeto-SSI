let session = {
    userId: null,
    mode:null,
    token: null
}


function display_screen(screen){
    const app = document.getElementById('app');
    app.innerHTML='';
    app.appendChild(screen);
}

/*Login vue*/
function login(){
    const main_container = document.createElement('div');
    main_container.className = "main_container";

    const title = document.createElement("h1")
    title.textContent = "Choose  your way to connect";
    title.className = "title";

    const button_container = document.createElement("div")
    button_container.className = "button_container"
    
    const connect_sso = document.createElement("div")
    
    const title_sso = document.createElement("h2");
    title_sso.textContent = "Login";
    const input_text_sso = document.createElement("input");
    input_text_sso.type = 'text';
    input_text_sso.placeholder= "Identifier";
    const button_sso = document.createElement("button");
    button_sso.textContent = "SSO connection";

    const connect_anonym = document.createElement("div");
    const title_anonym = document.createElement("h2");
    title_anonym.textContent= "Anonymous";
    const button_connect_anonynme = document.createElement("button");
    button_connect_anonynme.textContent = "Anonymous connection";

    button_sso.addEventListener( 'click', () =>{
        const id = input_text_sso.value;
        if (!id){
            alert("Please enter a login");
            return;
        }
        session.userId= id;
        session.mode = "SSO";
        display_screen(main_page());
    } )

    button_connect_anonynme.addEventListener("click", ()=> {
        const id = crypto.randomUUID();
        session.userId= id;
        session.mode = "anonymous";
        display_screen(main_page());
    })

    connect_sso.appendChild(title_sso);
    connect_sso.appendChild(input_text_sso);
    connect_sso.appendChild(button_sso);

    connect_anonym.appendChild(title_anonym);
    connect_anonym.appendChild(button_connect_anonynme);

    button_container.appendChild(connect_sso);
    button_container.appendChild(connect_anonym);

    main_container.appendChild(title);
    main_container.appendChild(button_container);

    return main_container;
}



let files= [
    {id:1, name:"blabla.pdf", testFile : new File(["je suis le contenue de blablablablabla."], "blabla.pdf", {type :"application/pdf"})},
    {id:2, name:"blublu.pdf", testFile : new File(["jejkduezuhnzdcubkcjdu blublu."], "blublu.pdf", {type: "text/plain"} )}
]


function upload_file(){
    const main_container = document.createElement("div");
    const title = document.createElement("h2");
    title.textContent = "Upload a file";

    const file = document.createElement("input");
    file.type = "file";

    const upload_button = document.createElement("button");
    upload_button.textContent = "upload";
    upload_button.addEventListener("click", () =>{
        const file_choose = file.files[0];
        if (!file_choose){
            alert("Choose a correct file");
            return;
        }

        let next_id = 1;
        if (files.length>0){
            next_id = ((files[files.length -1]).id) +1;
        }
        files.push({
            id : next_id,
            name :file_choose.name
        });

        display_screen(main_page());
    });
    console.log(files)

    main_container.appendChild(title);
    main_container.appendChild(file);
    main_container.appendChild(upload_button);
    return main_container;
}

function delete_file(){
    const main_container = document.createElement("div");
    const title = document.createElement("h2");
    title.textContent = "Delete a file";

    const input_file = document.createElement("input");
    input_file.type = "text";
    input_file.placeholder = "Name of the document to delete";
    const delete_button = document.createElement("button");
    delete_button.textContent = "delete_file";
    delete_button.addEventListener("click", () =>{
        files = files.filter((file) => file.name != input_file.value);
        display_screen(main_page());
    })

    main_container.appendChild(title);
    main_container.appendChild(input_file);
    main_container.appendChild(delete_button);
    return main_container;
}

function download(file){
    if (! file){
        alert("problem");
        return;
    }
    const url = URL.createObjectURL(file.testFile);
    const a = document.createElement("a");
    a.href= url;
    a.download = file.name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

function share(name_file){
    return 0
}

function display_files(){
    const main_container = document.createElement("div");
    files.forEach((file) => {
        const label = document.createElement("h4");
        label.textContent = file.name;
        const download_button = document.createElement("button");
        download_button.textContent=" Download";
        const share_button = document.createElement("button");
        share_button.textContent = "Share";

        download_button.addEventListener("click", ()=>{
            download(file)
        });
        share_button.addEventListener("click", () =>{
            share(file);
        }); 

        main_container.appendChild(label);
        main_container.appendChild(download_button);
        main_container.appendChild(share_button);
    });
    return main_container;
}

function log_out(){
    const log_out_button = document.createElement("button");
    log_out_button.textContent = "log out";
    log_out_button.addEventListener("click",() =>{
        session.userId = null;
        session.mode = null;
        session.token = null;
        display_screen(login());
    })
    return log_out_button;
}

function main_page(){
    const main_container = document.createElement("div");

    const title = document.createElement("h1");
    title.textContent = `Titre ???`;

    main_container.appendChild(title);
    main_container.appendChild(display_files());
    main_container.appendChild(upload_file());
    main_container.appendChild(delete_file());
    main_container.appendChild(log_out());

    return main_container;
}

display_screen(login());