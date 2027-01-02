// Confirm that the visitor is a signed-in customer before showing the account page.
fetch("/api/me").then(response=>response.json()).then(result=>{if(result.role==="owner")window.location.href="admin.html";else if(result.role==="customer")window.location.href="profile.html";else window.location.href="admin-login.html"}).catch(()=>window.location.href="admin-login.html");
fetch("/api/requests").then(response=>response.json()).then(result=>{const list=document.getElementById("customerRequests");const requests=result.requests||[];if(!requests.length)return;const groups={};requests.forEach(item=>{if(!groups[item.id])groups[item.id]={...item,items:[]};groups[item.id].items.push(item)});list.innerHTML=Object.values(groups).map(request=>`<article class="admin-card"><h3>Status: ${request.status}</h3><p>${request.items.map(item=>`${item.productName} × ${item.quantity} — ₹${item.ownerPrice}`).join("<br>")}</p><p>Original: ₹${request.originalTotal} | Discount: ₹${request.discountAmount} | Final: ₹${request.finalTotal}</p><p>${request.ownerNote||""}</p></article>`).join("")}).catch(()=>{});

// End the server session and return to the public website.
document.getElementById("logoutButton").addEventListener("click",async()=>{await fetch("/api/logout",{method:"POST"});window.location.href="index.html"});

// Delete the customer account after confirmation.
document.getElementById("deleteAccountButton").addEventListener("click",async()=>{if(!confirm("Delete your account and bookings?"))return;const response=await fetch("/api/account",{method:"DELETE"});if(response.ok)window.location.href="index.html"});
