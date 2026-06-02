#include<iostream>
#include<cstring>
using namespace std;
void ExploitableFunc(){
    char rekt[505];
    cout<<"Enter Input: ";
    gets(rekt);
    cout<<"Input Successful!";
}
int main(){
    ExploitableFunc();
    return 0;
}