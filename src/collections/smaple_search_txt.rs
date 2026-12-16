pub const TEXT: &str = r#"How unpleasant is Unsafe Rust?
I keep hearing things about how unsafe Rust is a pain to use; the ergonomics and how easily you can cause undefined behaviour. Is it really true in practice? The fact that the language is now part of the Linux kernel suggests that it cannot be that bad. I'm curious to know how Rustaceans who have experience in writing unsafe code feel about this.

59
·
64
u/ClickUp_App avatar
ClickUp_App
•
Promoted

Campaign plans in docs. Tasks in another tool. Feedback in Slack. ClickUp brings your marketing work into one place so your team can move faster.
View More
clickup.com
Thumbnail image: Campaign plans in docs. Tasks in another tool. Feedback in Slack. ClickUp brings your marketing work into one place so your team can move faster.
Comments Section
u/kohugaly avatar
kohugaly
•
3y ago
It is worse than writing equivalent unsafe code in, say, C. The main pain point is that Rust has a rather complicated relationship between raw pointers and non-raw pointers (mainly references and box). Namely is how they invalidate each other. A good rule of thumb is to mix them as little as possible. But eventually the raw-pointer-heavy unsafe code will have to interface with reference-heavy safe code, and that's where the tricky stuff is.

90
puttak
•
3y ago
The hard part is you need to make sure Rust rules still intact when you leave the unsafe context like don't have more than one mutable reference. You can read more information about this on UnsafeCell.


26
u/koczurekk avatar
koczurekk
•
3y ago
Umm, what do you mean by “leave the unsafe context”? You can’t alias mutable references (or break any other guarantees of references) in unsafe code. Unsafe doesn’t change semantics of the language, it’s a strict superset of safe Rust.


7
puttak
•
3y ago
You can produce multiple mutable references through a pointer in unsafe context.

7

8 more replies
SirKastic23
•
3y ago
The fact that the language is now part of the Linux kernel suggests that it cannot be that bad

I mean, considering the other language in the linux kernel is C, it absolutely can be that bad

I don't have experience with unsafe, but i think this article comparing zig to unsafe rust explain most of the pain points


119
drag0nryd3r
OP
•
3y ago
I've read this article, and I'm currently learning Zig, which is why I made this post. It's just that it's one person's experience, and I'd like to hear from more people whether they feel the same or not.

15
lenzo1337
•
3y ago
That's a good article I've read that one before. Don't think that reading through C code is that bad comparatively though. The syntax is pretty simple and you don't have to worry as much about someone having operator overloaded something dumb.

but that's jmho.


18
SirKastic23
•
3y ago
I don't think reading C is that bad, although i do hate having to run loops and weird imperative logic in my head to figure out what's going on

but writing C is awful, it's a pain to use, the ergonomics are ass, and it's really easy to cause UB

16

1 more reply

11 more replies
u/octoplvr avatar
octoplvr
•
3y ago
Well, you have to consider that in the Linux kernel case, some devs are designing a safe interface to unsafe code, and most driver writers will use that safe interface. So, for those driver writers it is going to be mostly safe Rust. The ones that will suffer with unsafe Rust are the kernel developers providing the safe wrappers to unsafe kernel code. Thus, developing Linux kernel drivers in Rust is not a measure of unsafe Rust coding “goodness”.


2
[deleted]
•
3y ago
The problem is that most users of Rust will use safe Rust anyway, by that logic nothing is a representative measure of unsafe Rust.

2

1 more reply
dlevac
•
3y ago
Here's the idea:

In a language like C or C++, when you publish a function. You usually mean there is at least one correct way to use it.

In Rust, when you publish a (safe) function, whether it contains unsafe code or not, you are telling others there are no way to use that function in safe Rust that will cause an incorrect program.

This is the main reason why unsafe Rust is harder to implement.


17
u/kprotty avatar
kprotty
•
3y ago
In Rust, when you publish a (safe) function, whether it contains unsafe code or not, you are telling others there are no way to use that function in safe Rust that will cause an incorrect program.

Note on wording here that \"correctness\" in this case means \"soundness\" (as in, lack of undefined behavior according to Rust). A program can be sound and still not \"correct\" for what it's trying to achieve, which can trip up some reading that statement given it's about APIs not language semantic reasoning.


15
[deleted]
•
3y ago
I like to give this example:

/// Adds 2 to the input value
pub fn add_two(x: i32) -> i32 {
    x + 3
}
Is it sound? Yes

Is it correct? No

11

1 more reply
u/LenovoIndia avatar
u/LenovoIndia
•
Promoted

Lenovo Legion Summer Sale = Peak Gamer Timing🎮
Shop Now
lenovo.com
Thumbnail image: 
Lenovo Legion Summer Sale = Peak Gamer Timing🎮

[deleted]
•
3y ago
matthieum
•
3y ago
I guess I'll buck the trend: I find it pleasant.

Whether writing C, C++, or unsafe Rust, I always tend to pepper my unsafe code with comments explaining why, exactly, what I'm doing is okay:

In C or C++, I need to go from memory, and it's all pretty informal.

In Rust, I follow the unsafe API check-list, justifying it one by one.

Guess one is easier to do, easier to review, and easier to maintain?

The divide between safe and unsafe also pushes towards more encapsulation of the unsafe parts -- trying to extract a principled API -- which generally leads me to write less unsafe code in Rust than in C or C++, in order to avoid repeating myself -- and having less code to write, I thus feel justified about being more paranoid (hello, debug_assert).

It is more verbose, but I find the verbosity justified, and helpful while re-reading the code -- even when re-reading it just a few seconds to minutes after writing it, as I re-evaluate whether what I've just written is actually sound.

So, all in all, I find writing Rust code pleasant.

8
maiteko
•
3y ago
Honestly, it’s not nearly as hard as people pretend.

I can’t speak for Zig, but I can compare to c++.

There’s a lot of ways you can shoot yourself by exposing c++ through a c abi, especially in modern c++. Such as trying to safely return a shared_ptr.

Rust handles this situations a lot more sensibly, providing ways to convert an rc to a raw pointer without decrementing the reference count, so you can guarantee it won’t get deleted out under the end user until they manually return it to you.

It makes the end apis much more predictable.

In my experience, most “really” complicated unsafe code usually is already implanted in the standard library or a third party library.

28
[deleted]
•
3y ago
If you just use it for FFI reasons it's not bad at all. It's safer than plain C and if you get a segfault you know EXACTLY where to look.

If you use it to go around the borrow checker I'd ask you why you're using Rust in the first place.

12
u/amarao_san avatar
amarao_san
•
3y ago
Oh, it's very pleasant. You have more freedom, you can float, you feel you are almighty. It's like a heroin, very, very pleasant. But for unknown reasons some people are avoiding it.

6

[deleted]
•
3y ago
u/Physical-Trip6132 avatar
Physical-Trip6132
•
3y ago
Unsafe rust brings one small part of your code to the memory safety level of, say, c++. It means that when something goes wrong, you know where to look. If unsafe rust is unpleasant, then so is the \"gold standard\" c.

3
[deleted]
•
3y ago
Unsafe Rust is generally much harder to get right than unsafe C or unsafe C++. There's no sugar coating it. Rust relies on many more invariants and guarantees that you have to account for than C or C++ do, so there's much more mental overhead.

Additionally, there's an expectation (sort of) that you should eventually provide some sort of safe API to wrap your unsafe code so that people using your code have a guarantee (made by you) that the code is safe to run. For example, the standard library wraps unsafe operations like Vec::get_unchecked in Vec::get for you. This \"wrapping\" process can be very nontrivial, because you basically have to guarantee that your code will not lead to undefined behavior ever, no matter what cursed things people do to it. This might seem simple on the surface, but consider things like BTreeMap, which relies on a strict total ordering of the keys, and now consider that you can implement the trait associated with \"strict total ordering\" for any type, even those which do not have a total ordering. The unsafe internals of BTreeMap need to be hardened against misused Ord implementations - that's not easy to get right!

So... why? Well, the simple answer is because unsafe Rust is much more rare compared to unsafe C or C++. In C, unsafe might be easier, but it's everywhere. Every array, every string, every pointer indirection, every nontrivial data structure is inherently unsafe. In Rust, those things are for the most part completely safe. Where in a C program you need to be on the lookout for unsafe code everywhere, in Rust it might be a few lines in an entire project, or even none at all. Seriously, for most projects unsafe code is an optimization more than it is a requirement - safe rust is extremely powerful on its own. Most of my projects don't have a single unsafe block in them anywhere.

To finish off, here's a great video (one of my favorites) by Ryan Levick as he goes through implementing Vec. It's not a guide to unsafe code or anything, but it's interesting to see all of the things you have to consider and how to deal with them, well worth the watch (slightly more on the advanced side though): https://youtu.be/3OL95gZgPWA

3

1 more reply
u/sevalla-hosting avatar
u/sevalla-hosting
•
Promoted

From $18K/month in cloud costs to $2k/month. Discover how ClearEstate made it happen with Sevalla.
Learn More
sevalla.com
Thumbnail image: From $18K/month in cloud costs to $2k/month. Discover how ClearEstate made it happen with Sevalla.
u/rjst01 avatar
rjst01
•
3y ago
I'm a relative rust newbie and I had cause to dabble in unsafe Rust recently. To sum up my experience as briefly as possible: Writing unsafe rust 'safely' requires a much deeper understanding of the semantics of the language than writing safe rust. I've implemented a non-trivial system in rust over the past 6 months mostly by myself and it has been stable and performant despite my relative inexperience. Although this problem had a trivial solution, the tools to understand it had not been necessary up until this point.

We're importing a crate that provides a rust interface to a C library we depend on. This crate provides all the unsafe code itself and provides a rust-style layer, doing nice things like wrapping raw C pointers in rust structs that impl Drop so they are automatically freed.

One function provided by the underlying C API has some optional parameters, which in C are specified by passing null pointers. However the rust function wrapping the C function did not expose a way to call the C function with a null pointer - it accepted a &str and immediately wrapped it in a CString. Should be a simple fix, I thought.

My first attempt to fix this fell afoul of the problem loudly warned about here. I don't still have the code from that attempt. However I do still have a sample of the next approach I tried, which to my reading is compliant with that warning, yet still resulted in undefined behaviour:

fn call_printstr_with_nullable(s: Option<&str>) {
    let s_cstr = s.map(|s| CString::new(s).unwrap());
    unsafe {
        // Undefined behaviour
        printstr(s_cstr.map(|s| s.as_ptr()).unwrap_or(ptr::null()));
    }
}
Destructuring the optional with a match expression led to the same result.

The problem here is that -either with a match expression or a call to .map(...) - move semantics mean that s_cstr is effectively consumed and I'm now left with a pointer off into space. The correct way to implemented this is to do s_cstr.as_ref().map(...) (or match &c_str if destructuring).

I had some help from both the upstream crate authors and the folks on the rust discord in figuring this out. The above code compiles and does not generate any warnings.

I was actually quite lucky here in that my incorrect code resulted in a wildly corrupted string being passed in 100% of the times that I ran it. The terrifying thing about UB is that it can appear to work fine until a compiler version bump or even some other code change that causes memory to be laid out differently.

(incidentally there is one usage of unsafe code in my project not in a third-party crate - where we call some ioctls to read kernel parameters. I couldn't find a crate that exposed 'safe' wrappers to them).

(edited to try to fix formatting)

3
u/SlinkyAvenger avatar
SlinkyAvenger
•
3y ago
It's as unpleasant as C, until you have to interface with safe Rust, where it becomes more unpleasant.

4
u/tialaramex avatar
tialaramex
•
3y ago
Rust has lots of very stringent rules about how things must be, in safe Rust you don't need to worry about those rules at all, because Rust ensures they're followed.

But in unsafe Rust you, the programmer, are responsible for ensuring you obey all of the rules at all times. No \"Well, it was just once it's probably fine\". No, \"Surely that doesn't really matter\". You must obey all the rules, all the time or all bets are off. This is the flip side of the above statement by the way, we could not have the wonderful experience in safe Rust without this situation for unsafe.

Let's take a seemingly trivial example, suppose I have a boolean named happy. In Rust this boolean can be true or false. In safe Rust we can't write a program where happy is any value other than true or false, and yet, we can determine by inspection that happy is at least one byte of data and a byte certainly has more than two possible values. Huh.

In unsafe Rust, you can reach into happy, and you can make the value of the byte 42. That's not true or false. That's Undefined Behaviour. All bets are off. Any amount of seemingly unrelated stuff in the program may break, or, maybe it works today but it breaks in the next Rust release, or, maybe it stays working for 5 years, then, it breaks on October 7th 2028 and nobody knows why. And it's all your fault because in unsafe Rust it is your obligation to ensure you obey all the rules, in this case, you need to make sure the boolean is true or false, not 42.

So that's why it has a reputation.

2
Robbepop
•
3y ago
I always feel bad when writing unsafe Rust code and that's exactly how it should be. :)

My golden rule is that every decision to use unsafe Rust is accompanied by either:

a benchmark that proves that using unsafe code actually improves performance

a comment stating the rational why this isn't possible in safe Rust.

2
lightmatter501
•
3y ago
Depends on what you are doing.

Building Yoke or other zero-copy utilities? Pretty painful.

Converting ascii null-terminated text into a String? Not that bad.

2
u/hekkonaay avatar
hekkonaay
•
3y ago
Even though it's a lot more work than in C/C++/etc., Rust gives you real options to reduce the surface area of your unsafe code as much as possible, and the ability to plug it into the type system and borrow checker to make it impossible to misuse.

There are no silver bullets, but at the moment no other language comes even close to Rust when it comes to writing unsafe code, just because MIRI exists. There's work being done to remove the biggest limitations, like no FFI or inline asm.

At the end of the day, if you're just going to slap unsafe everywhere because you're used to C/C++, of course Rust will feel worse than the other languages. You're not trying to work with the language, but against it. It's the same kind of situation as when someone unfamiliar with ownership semantics uses Rust and runs straight into a wall, resulting in the infamous \"fighting the borrow checker\" situation. Stop fighting it, take a step back, and try to properly understand it instead.
2"#;
