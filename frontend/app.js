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
    title.textContent = "Connect to a secure workspace";
    title.className = "title";

    const button_container = document.createElement("div")
    button_container.className = "button_container"
    
    const connect_sso = document.createElement("div")
    
    const title_sso = document.createElement("h2");
    title_sso.textContent = "Sign in with SSO";
    title_sso.className = "sub_title";
    const input_text_sso = document.createElement("input");
    input_text_sso.type = 'text';
    input_text_sso.placeholder= "Identifier";
    input_text_sso.className = "input";
    const button_sso = document.createElement("button");
    button_sso.textContent = "Log in";
    button_sso.className = "button_sso";

    const connect_anonym = document.createElement("div");
    const title_anonym = document.createElement("h2");
    title_anonym.textContent= "Sign in anonymously";
    title_anonym.className = "sub_title";
    const button_connect_anonynme = document.createElement("button");
    button_connect_anonynme.textContent = "Log in";
    button_connect_anonynme.className="button";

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
    const container = document.createElement("div");
    container.className = "upload_container";
    const file = document.createElement("input");
    file.type = "file";
    file.hidden = true;

    const upload_button = document.createElement("button");
    upload_button.textContent = "Upload file (max 10 MiB)";
    upload_button.className = "button_action";

    upload_button.addEventListener("click", () => {
        file.click();
    });

    file.addEventListener("change", () => {
        const file_choose = file.files[0];
        if (!file_choose){
            alert("Choose a correct file");
            return;
        }
        if (file_choose.size > 10 * 1024 * 1024){
            alert("File exceeds 10 MiB limit");
            return;
        }
        let next_id = 1;
        if (files.length > 0){
            next_id = ((files[files.length - 1]).id) + 1;
        }
        files.push({id: next_id, name: file_choose.name, testFile: file_choose});

        display_screen(main_page());
    });
    container.appendChild(file);
    container.appendChild(upload_button);
    return container;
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


function display_files(){
    const container = document.createElement("div");
    container.className = "card_section";

    const title = document.createElement("h2");
    title.textContent = "Your files";
    title.className = "sub_title";
    const files_list = document.createElement("div");
    files_list.className = "files_list";

    files.forEach((file) => {
        const row = document.createElement("div");
        row.className = "file_row";

        const label = document.createElement("span");
        label.textContent = file.name;
        label.className = "label";

        const actions = document.createElement("div");
        actions.className = "file_actions";

        const download_button = document.createElement("button");
        download_button.textContent = "Download";
        download_button.className = "button_small";

        const share_button = document.createElement("button");
        share_button.textContent = "Share";
        share_button.className = "button_small";

        const delete_button = document.createElement("button");
        delete_button.textContent = "Delete (mock)";
        delete_button.className = "button_small button_danger";

        download_button.addEventListener("click", () => 
            download(file));
        share_button.addEventListener("click", () => 
            display_screen(share(file)));
        delete_button.addEventListener("click", () => {   
            files = files.filter((file_) => file_.id !== file.id);
            display_screen(main_page());
        });
        container.appendChild(title);
        actions.appendChild(download_button);
        actions.appendChild(share_button);
        actions.appendChild(delete_button);

        row.appendChild(label);
        row.appendChild(actions);
        files_list.appendChild(row);
    });
    container.appendChild(files_list)
    container.appendChild(upload_file());
    return container;
}


function log_out(){
    const log_out_button = document.createElement("button");
    log_out_button.textContent = "Log out";
    log_out_button.className = "button_out";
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
    main_container.className = "main_container main_page_layout";
    const header = document.createElement("div");
    header.className = "header";
    const title = document.createElement("h1");
    title.textContent = "Personal Cloud";
    title.className = "header_title";
    header.appendChild(title);
    header.appendChild(log_out());
    main_container.appendChild(header);
    main_container.appendChild(display_files());
 
    return main_container;
}


function share(file){
    const main_container = document.createElement("div");
    main_container.className = "main_container";
    const return_button= document.createElement("button");
    return_button.textContent = "<-";
    return_button.className = "log_out_button";
    return_button.addEventListener("click", ()=>{
        display_screen(main_page());
    });

    const title = document.createElement("h1");
    title.className = "title";
    title.textContent = "Shamir Secret" + file.name;

    const people_container = document.createElement("div");
    const tilte_input_person = document.createElement("h2");
    tilte_input_person.textContent = "Recipients (separated by a comma) :"
    const input_people = document.createElement("input");
    input_people.type = "text";
    input_people.placeholder="ex: Toto, Tutu, Mina";

    const threshold_container =document.createElement("div");
    const title_threshold = document.createElement("h2");
    title_threshold.textContent = "NUmber of minimum shares to unolck secret";
    const input_threshold = document.createElement("input");

    const button_share = document.createElement("button");
    button_share.textContent = "share";
    button_share.className = "button";
    button_share.addEventListener("click", ()=>{
        const n = input_people.value.split(",");
        nb_n = n.length;

        if(input_threshold.value> input_people.length){
            alert("The threshold can't be superior than the number of people you share the secret with.");
            return;
        };
        if(!input_threshold || input_threshold.value<2){
            alert("You need at least 2 person for the threshold.");
            return;
        };

    });


    people_container.appendChild(tilte_input_person);
    people_container.appendChild(input_people);
    threshold_container.appendChild(title_threshold);
    threshold_container.appendChild(input_threshold);
    main_container.appendChild(return_button);
    main_container.appendChild(people_container);
    main_container.appendChild(threshold_container);
    main_container.appendChild(button_share);
    return main_container;    
}



display_screen(login());